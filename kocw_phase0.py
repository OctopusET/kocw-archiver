#!/usr/bin/env python3
"""Phase 0 KOCW full discovery and ISO 28500 WARC 1.1 archival scanner.

Subcommands:
  smoke [--out DIR]                      Test WARC 1.1 output and parser on 5 sample courses.
  discover [--out DIR] [--no-resolve]    Enumerate all KOCW kemIds across all listings and catalog.
  crawl [--out DIR] [--workers N]        Archive all kemView.do pages to WARC 1.1 + courses.jsonl.
  summarize [--out DIR] [--probe N]      Compute scope/size summary, SHA-256 manifest, RFC 3161 timestamp.
  upload-ia [--out DIR] [--identifier]   Upload Phase 0 WARCs, metadata, manifest, and timestamp to archive.org.
"""

import argparse
import datetime
import gzip
import hashlib
import html
import io
import json
import os
import random
import re
import socket
import subprocess
import threading
import time
import urllib.parse
import uuid
import zlib
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import requests
from requests.adapters import HTTPAdapter

DEFAULT_OUT = Path('phase0')
UA = 'Mozilla/5.0 (X11; Linux x86_64) kocw-archiver/1.0'
WARC_MAX_BYTES = 1024 * 1024 * 1024  # 1 GiB per .warc.gz
WARC_CONFORMS_TO = 'https://iipc.github.io/warc-specifications/specifications/warc-format/warc-1.1/'
KOCW_HOST_RE = re.compile(r'(?:^|\.)(?:kocw\.net|kocw\.or\.kr|kinxcdn\.com)$', re.I)

_tls = threading.local()
_ip_cache = {}
_ip_lock = threading.Lock()


def get_session() -> requests.Session:
    s = getattr(_tls, 'session', None)
    if s is None:
        s = requests.Session()
        adapter = HTTPAdapter(pool_connections=16, pool_maxsize=16)
        s.mount('https://', adapter)
        s.mount('http://', adapter)
        s.headers.update({'User-Agent': UA, 'Accept-Encoding': 'identity'})
        _tls.session = s
    return s


def utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class WarcWriter:
    """Thread-safe ISO 28500 WARC 1.1 writer using per-record gzip members."""

    def __init__(self, warc_dir: Path, prefix: str = 'kocw-phase0', max_bytes: int = WARC_MAX_BYTES):
        self.warc_dir = warc_dir
        self.prefix = prefix
        self.max_bytes = max_bytes
        self.lock = threading.Lock()
        self.warc_dir.mkdir(parents=True, exist_ok=True)
        self.seq = self._next_seq()
        self.fh = None
        self.filename = None
        self.warcinfo_id = None
        self.cur_size = 0

    def _next_seq(self) -> int:
        existing = sorted(self.warc_dir.glob(f'{self.prefix}-*.warc.gz'))
        if not existing:
            return 1
        nums = []
        for p in existing:
            m = re.search(r'-(\d+)\.warc\.gz$', p.name)
            if m:
                nums.append(int(m.group(1)))
        return max(nums) + 1 if nums else 1

    def _open_new(self):
        if self.fh:
            self.fh.close()
        self.filename = f'{self.prefix}-{self.seq:05d}.warc.gz'
        self.seq += 1
        self.fh = open(self.warc_dir / self.filename, 'wb')
        self.cur_size = 0
        self.warcinfo_id = f'<urn:uuid:{uuid.uuid4()}>'
        info_body = (
            'software: kocw_phase0.py/1.0\r\n'
            'format: WARC File Format 1.1\r\n'
            f'conformsTo: {WARC_CONFORMS_TO}\r\n'
            'description: KOCW pre-shutdown full metadata archive (2026-12)\r\n'
        ).encode('utf-8')
        self._write_record_unlocked([
            ('WARC-Type', 'warcinfo'),
            ('WARC-Date', utc_now()),
            ('WARC-Filename', self.filename),
            ('WARC-Record-ID', self.warcinfo_id),
            ('WARC-Block-Digest', f'sha256:{sha256_hex(info_body)}'),
            ('Content-Type', 'application/warc-fields'),
            ('Content-Length', str(len(info_body))),
        ], info_body)

    def _write_record_unlocked(self, headers, payload: bytes):
        buf = io.BytesIO()
        buf.write(b'WARC/1.1\r\n')
        for k, v in headers:
            buf.write(f'{k}: {v}\r\n'.encode('utf-8'))
        buf.write(b'\r\n')
        buf.write(payload)
        buf.write(b'\r\n\r\n')
        gz = gzip.compress(buf.getvalue(), compresslevel=6)
        offset = self.cur_size
        self.fh.write(gz)
        self.fh.flush()
        self.cur_size += len(gz)
        return self.filename, offset, len(gz)

    def write_exchange(self, method: str, url: str, req_headers: dict, req_body: bytes,
                       status: int, reason: str, resp_headers: list, resp_body: bytes,
                       remote_ip: str = ''):
        parsed = urllib.parse.urlsplit(url)
        path_q = parsed.path or '/'
        if parsed.query:
            path_q += '?' + parsed.query
        req_lines = [f'{method} {path_q} HTTP/1.1', f'Host: {parsed.netloc}']
        for k, v in req_headers.items():
            if k.lower() not in ('host', 'content-length'):
                req_lines.append(f'{k}: {v}')
        if req_body:
            req_lines.append(f'Content-Length: {len(req_body)}')
        req_block = ('\r\n'.join(req_lines) + '\r\n\r\n').encode('utf-8') + req_body

        # Dechunked and decoded response body: drop hop-by-hop/encoding headers and set exact Content-Length.
        clean_hdrs = [
            (k, v) for k, v in resp_headers
            if k.lower() not in ('transfer-encoding', 'content-length', 'content-encoding')
        ]
        clean_hdrs.append(('Content-Length', str(len(resp_body))))
        resp_head = (
            f'HTTP/1.1 {status} {reason or "OK"}\r\n'
            + ''.join(f'{k}: {v}\r\n' for k, v in clean_hdrs)
            + '\r\n'
        ).encode('latin-1', 'replace')
        resp_block = resp_head + resp_body

        now = utc_now()
        req_id = f'<urn:uuid:{uuid.uuid4()}>'
        resp_id = f'<urn:uuid:{uuid.uuid4()}>'
        payload_digest = sha256_hex(resp_body)

        with self.lock:
            if self.fh is None or self.cur_size >= self.max_bytes:
                self._open_new()
            req_warc_hdrs = [
                ('WARC-Type', 'request'),
                ('WARC-Target-URI', url),
                ('WARC-Date', now),
                ('WARC-Record-ID', req_id),
                ('WARC-Warcinfo-ID', self.warcinfo_id),
                ('WARC-Block-Digest', f'sha256:{sha256_hex(req_block)}'),
                ('Content-Type', 'application/http;msgtype=request'),
                ('Content-Length', str(len(req_block))),
            ]
            if remote_ip:
                req_warc_hdrs.append(('WARC-IP-Address', remote_ip))
            self._write_record_unlocked(req_warc_hdrs, req_block)

            resp_warc_hdrs = [
                ('WARC-Type', 'response'),
                ('WARC-Target-URI', url),
                ('WARC-Date', now),
                ('WARC-Record-ID', resp_id),
                ('WARC-Concurrent-To', req_id),
                ('WARC-Warcinfo-ID', self.warcinfo_id),
                ('WARC-Block-Digest', f'sha256:{sha256_hex(resp_block)}'),
                ('WARC-Payload-Digest', f'sha256:{payload_digest}'),
                ('Content-Type', 'application/http;msgtype=response'),
                ('Content-Length', str(len(resp_block))),
            ]
            if remote_ip:
                resp_warc_hdrs.append(('WARC-IP-Address', remote_ip))
            fname, offset, length = self._write_record_unlocked(resp_warc_hdrs, resp_block)

        return {
            'file': fname,
            'offset': offset,
            'length': length,
            'record_id': resp_id,
            'payload_sha256': payload_digest,
            'http_status': status,
            'date': now,
        }

    def close(self):
        with self.lock:
            if self.fh:
                self.fh.close()
                self.fh = None


def resolve_ip(host: str) -> str:
    if not host:
        return ''
    with _ip_lock:
        ip = _ip_cache.get(host)
    if ip is None:
        try:
            ip = socket.gethostbyname(host)
        except OSError:
            ip = ''
        with _ip_lock:
            _ip_cache[host] = ip
    return ip


def warc_fetch(writer: WarcWriter, method: str, url: str, data=None, extra_headers=None, timeout=30, retries=3):
    session = get_session()
    headers = {'User-Agent': UA, 'Accept-Encoding': 'identity'}
    if extra_headers:
        headers.update(extra_headers)
    req_body = b''
    if data is not None:
        req_body = urllib.parse.urlencode(data).encode('utf-8')
        headers['Content-Type'] = 'application/x-www-form-urlencoded'

    last_err = None
    for attempt in range(retries):
        try:
            r = session.request(
                method, url, data=req_body if data is not None else None,
                headers=headers, timeout=timeout, allow_redirects=True,
            )
            raw_hdrs = list(r.headers.items())
            if getattr(r.raw, 'headers', None) is not None and hasattr(r.raw.headers, 'items'):
                raw_hdrs = list(r.raw.headers.items())
            host = urllib.parse.urlsplit(r.url).hostname or ''
            wmeta = writer.write_exchange(
                method, r.url, headers, req_body,
                r.status_code, r.reason, raw_hdrs, r.content, resolve_ip(host),
            )
            return r.content, wmeta
        except Exception as e:
            last_err = e
            if attempt < retries - 1:
                time.sleep(2 * (attempt + 1))
    raise last_err


def clean_text(s: str) -> str:
    return ' '.join(html.unescape(re.sub(r'<[^>]+>', ' ', s)).split())


def norm(s: str) -> str:
    return re.sub(r'\s+', '', s or '')


def classify_license(url_or_code) -> str:
    if not url_or_code:
        return 'NONE'
    low = url_or_code.lower()
    if 'creativecommons.org' in low:
        return 'CC'
    if 'kogl' in low or '공공누리' in low:
        return 'KOGL'
    return 'OTHER'


def license_of(page: str):
    m = re.search(r'href="([^"]+)"\s+id="cclLink"', page)
    if m:
        return m.group(1).strip()
    m = re.search(r'(https?://www\.kogl\.or\.kr[^"\']*)', page)
    if m:
        return m.group(1).strip()
    if '공공누리' in page:
        return 'KOGL'
    return None


def is_kocw_host(url: str) -> bool:
    if not url:
        return False
    if url.startswith('/'):
        return True
    host = urllib.parse.urlsplit(url).hostname or ''
    return bool(KOCW_HOST_RE.search(host))


HTML_ENTITY_RE = re.compile(r'&(?:#\d+|#x[0-9a-fA-F]+|[A-Za-z][A-Za-z0-9]*);')


def unescape_url(raw: str) -> str:
    """Decode semicolon-terminated HTML entities in a URL without altering bare query params."""
    return HTML_ENTITY_RE.sub(lambda m: html.unescape(m.group(0)), (raw or '').strip())


def parse_kem_view(kem_id: int, page: str) -> dict:
    cid_m = re.search(r'cview\.do\?cid=([0-9a-fA-F]+)', page)
    title_m = re.search(r'og:title"\s+content="([^"]*)"', page)
    thumb_m = re.search(r'(/home/common/contents/thumbnail/(?!vod\.png)[^\s"\'<>]+)', page)
    if not thumb_m:
        thumb_m = re.search(r'og:image"\s+content="([^"]*)"', page)

    i = page.find('<h3 class="detailTitle"')
    block = clean_text(page[i:i + 8000]) if i >= 0 else ''

    def field(name: str) -> str:
        m = re.search(name + r' (.+?) (?:주제분류|강의학기|조회수|평점|제공대학|교수자|$)', block)
        return m.group(1).strip() if m else ''

    tit_info = re.search(r'<ul class="detailTitInfo">(.*?)</ul>', page, re.S)
    info_lis = [clean_text(x) for x in re.findall(r'<li[^>]*>(.*?)</li>', tit_info.group(1), re.S)] if tit_info else []
    univ = info_lis[0] if len(info_lis) > 0 else ''
    prof = info_lis[1] if len(info_lis) > 1 else ''

    lectures = {}
    fplay_re = re.compile(
        r"f_play\(\s*'([^']*)'\s*,\s*'(\d+)'\s*,\s*'(\d+)'\s*,\s*(\d+)\s*,\s*'((?:[^'\\]|\\.)*)'\s*,\s*'(\d+)'"
        r"(?:\s*,\s*'((?:[^'\\]|\\.)*)')?"
    )
    captions = set()
    for m in fplay_re.finditer(page):
        loc, _, lid, _, ltitle, num, cap = m.groups()
        cap = unescape_url((cap or '').replace("\\'", "'"))
        if cap:
            captions.add(urllib.parse.urljoin('https://www.kocw.net', cap))
        lectures.setdefault(int(num), {
            'num': int(num),
            'lectureId': int(lid),
            'title': html.unescape(ltitle.replace("\\'", "'")).strip(),
            'loc': loc,
            'captionUrl': cap,
        })

    docs = {}
    fvew_re = re.compile(
        r"f_vewLec\(\s*'((?:[^'\\]|\\.)*)'\s*,\s*'(\d+)'\s*,\s*'(\d+)'\s*,\s*(\d+)\s*,\s*(\d+)"
    )
    for m in fvew_re.finditer(page):
        url, _, lid, dtype, _ = m.groups()
        url = unescape_url(url.replace("\\'", "'"))
        if not url:
            continue
        docs.setdefault(url, {
            'url': url,
            'lectureId': int(lid),
            'downtype': int(dtype),
            'host': urllib.parse.urlsplit(url).hostname or '',
            'kocw_hosted': is_kocw_host(url),
        })

    # Capture extra document URLs referenced in downDocFile() zip.file(...)
    for m in re.finditer(r"urlToPromise\(\s*'((?:[^'\\]|\\.)+)'\s*\)", page):
        url = unescape_url(m.group(1).replace("\\'", "'"))
        if url and url not in docs:
            docs[url] = {
                'url': url,
                'lectureId': 0,
                'downtype': 0,
                'host': urllib.parse.urlsplit(url).hostname or '',
                'kocw_hosted': is_kocw_host(url),
            }

    # Capture subtitle URLs anywhere in the page
    for m in re.finditer(r"(?:https?://[^\s'\"<>]+|/home/caption/[^\s'\"<>]+)\.(?:vtt|srt|smi)", page, re.I):
        captions.add(urllib.parse.urljoin('https://www.kocw.net', unescape_url(m.group(0))))

    lic = license_of(page)
    desc_m = re.search(r'평점 \S+ \(\d+\) (.*)', block)
    return {
        'kemId': kem_id,
        'cid': cid_m.group(1) if cid_m else '',
        'title': html.unescape(title_m.group(1)).strip() if title_m else '',
        'univ': univ,
        'prof': prof,
        'subject': field('주제분류'),
        'term': field('강의학기'),
        'views': field('조회수'),
        'rating': field('평점'),
        'license': lic,
        'license_type': classify_license(lic),
        'thumbnail': urllib.parse.urljoin('https://www.kocw.net', unescape_url(thumb_m.group(1))) if thumb_m else '',
        'description': desc_m.group(1)[:600] if desc_m else '',
        'lectures': [lectures[k] for k in sorted(lectures)],
        'docs': list(docs.values()),
        'captions': sorted(captions),
        'exists': ('detailTitle' in page) or bool(lectures) or bool(docs),
    }


def validate_warc_gz(warc_path: Path):
    """Read back every gzip member in a .warc.gz and verify headers, lengths, and SHA-256 digests."""
    raw = warc_path.read_bytes()
    pos = 0
    records = 0
    types = Counter()
    while pos < len(raw):
        dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
        rec = dec.decompress(raw[pos:])
        consumed = len(raw[pos:]) - len(dec.unused_data)
        pos += consumed

        hdr_end = rec.index(b'\r\n\r\n')
        hdr_lines = rec[:hdr_end].decode('utf-8').split('\r\n')
        assert hdr_lines[0] == 'WARC/1.1', f'bad version: {hdr_lines[0]}'
        hdrs = dict(line.split(': ', 1) for line in hdr_lines[1:])
        clen = int(hdrs['Content-Length'])
        block = rec[hdr_end + 4:hdr_end + 4 + clen]
        assert len(block) == clen, f'length mismatch: {len(block)} != {clen}'
        assert rec[hdr_end + 4 + clen:] == b'\r\n\r\n', 'missing WARC record terminator'
        assert hdrs['WARC-Block-Digest'] == f'sha256:{sha256_hex(block)}', 'block digest mismatch'
        if hdrs['WARC-Type'] == 'response' and 'WARC-Truncated' not in hdrs:
            http_end = block.index(b'\r\n\r\n')
            payload = block[http_end + 4:]
            assert hdrs['WARC-Payload-Digest'] == f'sha256:{sha256_hex(payload)}', 'payload digest mismatch'
        records += 1
        types[hdrs['WARC-Type']] += 1
    return records, dict(types)


def cmd_smoke(out_dir: Path):
    smoke_dir = out_dir / 'smoke_test'
    smoke_dir.mkdir(parents=True, exist_ok=True)
    for old in smoke_dir.glob('*.warc.gz'):
        old.unlink()
    writer = WarcWriter(smoke_dir, prefix='smoke')
    samples = [1484423, 1052562, 1151558, 1046323, 1128007]
    try:
        for kem_id in samples:
            url = f'https://www.kocw.net/home/search/kemView.do?kemId={kem_id}'
            body, wmeta = warc_fetch(writer, 'GET', url)
            parsed = parse_kem_view(kem_id, body.decode('utf-8', 'replace'))
            kocw_docs = sum(1 for d in parsed['docs'] if d['kocw_hosted'])
            ext_docs = sum(1 for d in parsed['docs'] if not d['kocw_hosted'])
            print(
                f'kemId={kem_id} status={wmeta["http_status"]} title={parsed["title"]!r} '
                f'lic={parsed["license_type"]} lecs={len(parsed["lectures"])} '
                f'docs={kocw_docs}kocw/{ext_docs}ext caps={len(parsed["captions"])}'
            )
    finally:
        writer.close()

    warc_file = smoke_dir / 'smoke-00001.warc.gz'
    nrec, types = validate_warc_gz(warc_file)
    print(f'WARC validation PASSED: {warc_file.name} ({warc_file.stat().st_size} bytes, {nrec} records, {types})')


def parse_catalog_html(raw_html: str):
    rows = []
    for tr in re.findall(r'<tr[^>]*>(.*?)</tr>', raw_html, re.S | re.I):
        tds = [clean_text(td) for td in re.findall(r'<td[^>]*>(.*?)</td>', tr, re.S | re.I)]
        if len(tds) == 11 and tds[0].isdigit():
            rows.append({
                'rank': int(tds[0]),
                'title': tds[1],
                'term': tds[2],
                'univ': tds[3],
                'prof': tds[4],
                'major1': tds[5],
                'major2': tds[6],
                'major3': tds[7],
                'theme': tds[8],
                'views': int(tds[10].replace(',', '') or 0),
            })
    return rows


def cmd_discover(out_dir: Path, resolve_unmatched: bool = True, seed_files=None):
    warc_dir = out_dir / 'warc'
    discovered_file = out_dir / 'discovered_kems.json'
    catalog_html = out_dir / 'catalog_latest.html'
    unmatched_file = out_dir / 'unmatched_catalog.json'

    out_dir.mkdir(parents=True, exist_ok=True)
    writer = WarcWriter(warc_dir, prefix='kocw-phase0-discover')
    discovered = {}  # str(kemId) -> listing meta dict
    if discovered_file.exists():
        discovered = json.loads(discovered_file.read_text(encoding='utf-8'))
        print(f'Loaded {len(discovered)} existing discovered kemIds', flush=True)

    def add_kem(kem_id, source, meta=None):
        k = str(int(kem_id))
        entry = discovered.setdefault(k, {'kemId': int(kem_id), 'sources': []})
        if source not in entry['sources']:
            entry['sources'].append(source)
        if meta:
            entry.update({mk: mv for mk, mv in meta.items() if mv is not None})

    try:
        # 1. Optional local JSON seed files
        for seed in (seed_files or []):
            p = Path(seed)
            if not p.exists():
                continue
            arr = json.loads(p.read_text(encoding='utf-8'))
            for item in arr:
                kid = item.get('kemId') or (item.get('course') or {}).get('kemId')
                if kid:
                    add_kem(kid, p.name)
        print(f'[1/5] Local seeds: {len(discovered)} kemIds', flush=True)

        # 2. majorCourses/lev.do (taxonCode 01..07, pageSize=200)
        for tc in ('01', '02', '03', '04', '05', '06', '07'):
            page = 1
            total = None
            seen_tc = 0
            obj = {}
            while True:
                body, _ = warc_fetch(
                    writer, 'POST', 'https://www.kocw.net/home/search/majorCourses/lev.do',
                    data={'taxonCode': tc, 'sortOption': '0', 'page': str(page), 'pageSize': '200'},
                    extra_headers={'X-Requested-With': 'XMLHttpRequest'},
                    timeout=60,
                )
                obj = json.loads(body.decode('utf-8', 'replace'))[0]
                if total is None:
                    total = int(obj.get('subjTotalCount') or 0)
                items = obj.get('subjCourseList') or []
                for it in items:
                    if it.get('kemId'):
                        add_kem(it['kemId'], f'major:{tc}', {
                            'title': it.get('title'),
                            'univ': it.get('univName'),
                            'prof': it.get('professor'),
                            'term': it.get('term'),
                            'taxonName': it.get('taxonName'),
                            'courseCount': it.get('courseCount'),
                            'viewCount': it.get('viewCount'),
                            'createdDate': it.get('createdDate'),
                            'languageCode': it.get('languageCode'),
                            'subtitles': it.get('subtitles'),
                            'aiCapCnt': it.get('aiCapCnt'),
                            'isSignLang': it.get('isSignLang'),
                            'contentType': it.get('contentType'),
                        })
                seen_tc += len(items)
                if not items or seen_tc >= total:
                    break
                page += 1
            print(
                f'  major taxon={tc} ({obj.get("subjName")}): {seen_tc}/{total}, total unique={len(discovered)}',
                flush=True,
            )
        discovered_file.write_text(json.dumps(discovered, ensure_ascii=False), encoding='utf-8')
        print(f'[2/5] After majorCourses: {len(discovered)} unique kemIds', flush=True)

        # 3. univCoursesAll.do (char_1..char_14, pageSize=100)
        for ch in range(1, 15):
            page = 1
            max_page = 1
            while page <= max_page:
                url = (
                    'https://www.kocw.net/home/search/univCoursesAll.do'
                    f'?ud=1&so1=1&so2=2&classId1=char_{ch}&page={page}&pageSize=100'
                )
                body, _ = warc_fetch(writer, 'GET', url, timeout=45)
                txt = body.decode('utf-8', 'replace')
                if page == 1:
                    pages = [int(x) for x in re.findall(r'page=(\d+)', txt)]
                    max_page = max(pages) if pages else 1
                kems = re.findall(r'f_getLectures2\(this,(\d+)', txt)
                for k in kems:
                    add_kem(k, f'univ:char_{ch}')
                if not kems:
                    break
                page += 1
            print(f'  univ char_{ch}: {max_page} pages, total unique={len(discovered)}', flush=True)
        discovered_file.write_text(json.dumps(discovered, ensure_ascii=False), encoding='utf-8')
        print(f'[3/5] After univCoursesAll: {len(discovered)} unique kemIds', flush=True)

        # 4. orgCoursesAll.do (pageSize=100)
        page = 1
        max_page = 1
        while page <= max_page:
            url = f'https://www.kocw.net/home/search/orgCoursesAll.do?od=1&so1=1&so2=2&page={page}&pageSize=100'
            body, _ = warc_fetch(writer, 'GET', url, timeout=45)
            txt = body.decode('utf-8', 'replace')
            if page == 1:
                pages = [int(x) for x in re.findall(r'page=(\d+)', txt)]
                max_page = max(pages) if pages else 1
            kems = re.findall(r'f_getLectures2\(this,(\d+)', txt)
            for k in kems:
                add_kem(k, 'org')
            if not kems:
                break
            page += 1
        discovered_file.write_text(json.dumps(discovered, ensure_ascii=False), encoding='utf-8')
        print(f'[4/5] After orgCoursesAll ({max_page} pages): {len(discovered)} unique kemIds', flush=True)

        # 5. Fresh kocwStatisticsExcel.do statType=5
        body, _ = warc_fetch(
            writer, 'POST', 'https://www.kocw.net/home/kocwStatisticsExcel.do',
            data={'statType': '5'}, timeout=90,
        )
        catalog_html.write_bytes(body)
        cat_rows = parse_catalog_html(body.decode('utf-8', 'replace'))
        print(f'[5/5] Fresh catalog rows: {len(cat_rows)}', flush=True)

        # Cross-check catalog against discovered courses by normalized title and professor
        known_pairs = set()
        for entry in discovered.values():
            t = norm(entry.get('title', ''))
            p = norm((entry.get('prof') or '').split(',')[0])
            if t:
                known_pairs.add((t, p))
                known_pairs.add((t, ''))

        unmatched = []
        for r in cat_rows:
            t = norm(r['title'])
            p = norm(r['prof'].split(',')[0])
            if (t, p) not in known_pairs and (t, '') not in known_pairs:
                unmatched.append(r)
        unmatched_file.write_text(json.dumps(unmatched, ensure_ascii=False, indent=1), encoding='utf-8')
        theme_counts = Counter(r['theme'] for r in unmatched)
        print(
            f'Catalog rows unmatched by title/prof: {len(unmatched)} (themes: {theme_counts.most_common(8)})',
            flush=True,
        )

        if resolve_unmatched and unmatched:
            print(f'Resolving {len(unmatched)} unmatched catalog rows via search.do...', flush=True)
            lock = threading.Lock()
            found_new = [0]

            def search_row(row):
                prof = row['prof'].split(',')[0].strip()
                q = f'{row["title"]} {prof}'.strip()
                try:
                    b, _ = warc_fetch(
                        writer, 'POST', 'https://www.kocw.net/home/search/search.do',
                        data={'query': q}, timeout=30, retries=2,
                    )
                    txt = b.decode('utf-8', 'replace')
                    for item in txt.split('class="listWrap2"')[1:]:
                        km = re.search(r'f_getLectures2\(this,(\d+)', item)
                        if km:
                            kid = int(km.group(1))
                            with lock:
                                before = len(discovered)
                                add_kem(kid, 'catalog_search')
                                if len(discovered) > before:
                                    found_new[0] += 1
                except Exception:
                    pass

            with ThreadPoolExecutor(max_workers=6) as pool:
                futs = [pool.submit(search_row, r) for r in unmatched]
                for idx, _ in enumerate(as_completed(futs), 1):
                    if idx % 200 == 0 or idx == len(futs):
                        print(
                            f'  search resolve: {idx}/{len(futs)}, new kemIds={found_new[0]}, total={len(discovered)}',
                            flush=True,
                        )
                        with lock:
                            discovered_file.write_text(json.dumps(discovered, ensure_ascii=False), encoding='utf-8')

        discovered_file.write_text(json.dumps(discovered, ensure_ascii=False), encoding='utf-8')
        print(f'DISCOVER COMPLETE: {len(discovered)} total unique kemIds -> {discovered_file}', flush=True)
    finally:
        writer.close()


def cmd_crawl(out_dir: Path, workers: int = 8):
    warc_dir = out_dir / 'warc'
    discovered_file = out_dir / 'discovered_kems.json'
    courses_file = out_dir / 'courses.jsonl'
    errors_file = out_dir / 'errors.jsonl'

    if not discovered_file.exists():
        raise SystemExit(f'{discovered_file} not found; run discover first')
    discovered = json.loads(discovered_file.read_text(encoding='utf-8'))

    done = set()
    if courses_file.exists():
        with open(courses_file, encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    done.add(int(json.loads(line)['kemId']))
                except Exception:
                    pass

    # Sort descending by viewCount so highest-demand courses archive first
    todo = [(int(k), v) for k, v in discovered.items() if int(k) not in done]
    todo.sort(key=lambda kv: -(kv[1].get('viewCount') or 0))
    total = len(discovered)
    print(f'Crawl starting: {len(done)}/{total} already archived, {len(todo)} remaining (workers={workers})', flush=True)
    if not todo:
        print('Nothing to crawl.')
        return

    writer = WarcWriter(warc_dir, prefix='kocw-phase0-kem')
    out_lock = threading.Lock()
    t0 = time.time()
    ok_cnt = [0]
    err_cnt = [0]

    def fetch_one(kem_id, listing):
        url = f'https://www.kocw.net/home/search/kemView.do?kemId={kem_id}'
        try:
            body, wmeta = warc_fetch(writer, 'GET', url, timeout=30, retries=3)
            rec = parse_kem_view(kem_id, body.decode('utf-8', 'replace'))
            rec['listing'] = {k: v for k, v in listing.items() if k != 'kemId'}
            rec['warc'] = wmeta
            with out_lock:
                with open(courses_file, 'a', encoding='utf-8') as f:
                    f.write(json.dumps(rec, ensure_ascii=False) + '\n')
                ok_cnt[0] += 1
        except Exception as e:
            with out_lock:
                with open(errors_file, 'a', encoding='utf-8') as f:
                    f.write(
                        json.dumps({'kemId': kem_id, 'error': str(e), 'date': utc_now()}, ensure_ascii=False) + '\n'
                    )
                err_cnt[0] += 1

    try:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futs = [pool.submit(fetch_one, kid, meta) for kid, meta in todo]
            for idx, _ in enumerate(as_completed(futs), 1):
                if idx % 200 == 0 or idx == len(futs):
                    elapsed = time.time() - t0
                    rate = idx / elapsed if elapsed > 0 else 0
                    eta = (len(futs) - idx) / rate if rate > 0 else 0
                    print(
                        f'  [{utc_now()}] {len(done) + ok_cnt[0]}/{total} done '
                        f'(+{ok_cnt[0]} ok, {err_cnt[0]} err, {rate:.1f}/s, ETA {eta/60:.1f}m)',
                        flush=True,
                    )
    finally:
        writer.close()
    print(f'CRAWL COMPLETE: +{ok_cnt[0]} ok, {err_cnt[0]} errors', flush=True)


def probe_video_sizes(lectures_pool: list, sample_n: int):
    rng = random.Random(42)
    picks = rng.sample(lectures_pool, min(sample_n, len(lectures_pool)))
    sizes = []
    hosts = Counter()
    errors = 0

    def probe_one(loc):
        session = get_session()
        try:
            r = session.post('https://www.kocw.net/home/vod.do', data={'l': loc, 't': 'm'}, timeout=25)
            vurl = r.text.strip()
            if not vurl.startswith(('http://', 'https://')):
                return None, None
            host = urllib.parse.urlsplit(vurl).hostname or ''
            r2 = session.get(vurl, headers={'Range': 'bytes=0-0'}, timeout=25)
            cr = r2.headers.get('Content-Range', '')
            m = re.search(r'/(\d+)$', cr)
            if m:
                return int(m.group(1)), host
            cl = r2.headers.get('Content-Length')
            if r2.status_code == 200 and cl and cl.isdigit():
                return int(cl), host
            return None, host
        except Exception:
            return None, None

    with ThreadPoolExecutor(max_workers=8) as pool:
        for sz, host in pool.map(probe_one, picks):
            if host:
                hosts[host] += 1
            if sz and sz > 10000:
                sizes.append(sz)
            else:
                errors += 1

    if not sizes:
        return {'sampled': len(picks), 'ok': 0, 'errors': errors}
    sizes.sort()
    avg = sum(sizes) / len(sizes)
    return {
        'sampled': len(picks),
        'ok': len(sizes),
        'errors': errors,
        'avg_mb': round(avg / 1024 / 1024, 1),
        'median_mb': round(sizes[len(sizes) // 2] / 1024 / 1024, 1),
        'min_mb': round(sizes[0] / 1024 / 1024, 1),
        'max_mb': round(sizes[-1] / 1024 / 1024, 1),
        'vod_hosts': dict(hosts.most_common()),
    }


def cmd_summarize(out_dir: Path, probe_n: int = 100):
    warc_dir = out_dir / 'warc'
    discovered_file = out_dir / 'discovered_kems.json'
    courses_file = out_dir / 'courses.jsonl'
    summary_file = out_dir / 'summary.json'
    catalog_html = out_dir / 'catalog_latest.html'
    unmatched_file = out_dir / 'unmatched_catalog.json'

    if not courses_file.exists():
        raise SystemExit(f'{courses_file} not found; run crawl first')

    courses = {}
    with open(courses_file, encoding='utf-8') as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            obj = json.loads(line)
            courses[int(obj['kemId'])] = obj

    lic_counts = Counter()
    kocw_vid_courses = 0
    kocw_vids = 0
    kocw_doc_courses = 0
    kocw_docs = 0
    ext_doc_courses = 0
    ext_docs = 0
    cap_courses = 0
    cap_files = 0
    ext_hosts = Counter()
    kocw_doc_hosts = Counter()
    all_locs = []
    missing_pages = 0

    for c in courses.values():
        if not c.get('exists'):
            missing_pages += 1
            continue
        lic_counts[c.get('license_type', 'NONE')] += 1
        lecs = c.get('lectures') or []
        if lecs:
            kocw_vid_courses += 1
            kocw_vids += len(lecs)
            for lec in lecs:
                if lec.get('loc'):
                    all_locs.append(lec['loc'])
        kdocs = [d for d in (c.get('docs') or []) if d.get('kocw_hosted')]
        edocs = [d for d in (c.get('docs') or []) if not d.get('kocw_hosted')]
        if kdocs:
            kocw_doc_courses += 1
            kocw_docs += len(kdocs)
            for d in kdocs:
                kocw_doc_hosts[d.get('host', '')] += 1
        if edocs:
            ext_doc_courses += 1
            ext_docs += len(edocs)
            for d in edocs:
                ext_hosts[d.get('host', '')] += 1
        caps = c.get('captions') or []
        if caps:
            cap_courses += 1
            cap_files += len(caps)

    size_est = probe_video_sizes(all_locs, probe_n) if (probe_n > 0 and all_locs) else None
    est_tib = round(kocw_vids * size_est['avg_mb'] / 1024 / 1024, 2) if (size_est and size_est.get('ok')) else None

    summary = {
        'generated_utc': utc_now(),
        'total_crawled': len(courses),
        'existing_courses': len(courses) - missing_pages,
        'missing_or_empty': missing_pages,
        'licenses': dict(lic_counts),
        'kocw_hosted_video_courses': kocw_vid_courses,
        'kocw_hosted_videos': kocw_vids,
        'kocw_hosted_doc_courses': kocw_doc_courses,
        'kocw_hosted_docs': kocw_docs,
        'kocw_doc_hosts': dict(kocw_doc_hosts.most_common()),
        'caption_courses': cap_courses,
        'caption_files': cap_files,
        'external_link_courses': ext_doc_courses,
        'external_links': ext_docs,
        'external_hosts_top25': dict(ext_hosts.most_common(25)),
        'video_size_probe': size_est,
        'estimated_total_video_tib': est_tib,
    }
    summary_file.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding='utf-8')
    print(json.dumps(summary, ensure_ascii=False, indent=2))

    # Write manifest-sha256.txt for all Phase 0 artifacts
    manifest_path = out_dir / 'manifest-sha256.txt'
    targets = sorted(warc_dir.glob('*.warc.gz')) + [
        p for p in (discovered_file, courses_file, summary_file, catalog_html, unmatched_file)
        if p.exists()
    ]
    lines = []
    for p in targets:
        h = hashlib.sha256()
        with open(p, 'rb') as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b''):
                h.update(chunk)
        rel = p.relative_to(out_dir).as_posix()
        lines.append(f'{h.hexdigest()}  {rel}')
    manifest_path.write_text('\n'.join(lines) + '\n', encoding='utf-8')
    print(f'Wrote {manifest_path} ({len(lines)} entries)')

    # Generate RFC 3161 TSA timestamp over manifest-sha256.txt using openssl ts
    tsq = out_dir / 'manifest-sha256.txt.tsq'
    tsr = out_dir / 'manifest-sha256.txt.tsr'
    try:
        subprocess.run(
            ['openssl', 'ts', '-query', '-data', str(manifest_path), '-sha256', '-cert', '-out', str(tsq)],
            check=True, capture_output=True,
        )
        for tsa_url in ('http://timestamp.digicert.com', 'https://freetsa.org/tsr'):
            try:
                r = requests.post(
                    tsa_url, data=tsq.read_bytes(),
                    headers={'Content-Type': 'application/timestamp-query'}, timeout=20,
                )
                if r.status_code == 200 and len(r.content) > 100:
                    tsr.write_bytes(r.content)
                    print(f'RFC 3161 timestamp saved: {tsr} (from {tsa_url})')
                    break
            except Exception as e:
                print(f'TSA {tsa_url} failed: {e}')
    except Exception as e:
        print(f'RFC 3161 generation skipped: {e}')


DEFAULT_IA_IDENTIFIER = 'kocw-2026-phase0-metadata'
PHASE0_UPLOAD_FILES = (
    'courses.jsonl',
    'discovered_kems.json',
    'summary.json',
    'catalog_latest.html',
    'unmatched_catalog.json',
    'manifest-sha256.txt',
    'manifest-sha256.txt.tsq',
    'manifest-sha256.txt.tsr',
)


def cmd_upload_ia(out_dir: Path, identifier: str = DEFAULT_IA_IDENTIFIER, dry_run: bool = False):
    warc_dir = out_dir / 'warc'
    targets = sorted(warc_dir.glob('*.warc.gz')) if warc_dir.is_dir() else []
    targets += [out_dir / name for name in PHASE0_UPLOAD_FILES if (out_dir / name).is_file()]
    if not targets:
        raise SystemExit(f'No Phase 0 artifacts found in {out_dir}')

    total_bytes = sum(p.stat().st_size for p in targets)
    summary_file = out_dir / 'summary.json'
    summary = {}
    if summary_file.is_file():
        try:
            summary = json.loads(summary_file.read_text(encoding='utf-8'))
        except Exception:
            summary = {}

    snap_date = (summary.get('generated_utc') or utc_now())[:10]
    desc = (
        'Pre-shutdown ISO 28500 WARC 1.1 metadata archive of Korea Open CourseWare '
        '(KOCW, https://www.kocw.net), scheduled for permanent shutdown on 2026-12-30 24:00 KST. '
        'Includes WARC 1.1 captures, courses.jsonl, catalog exports, SHA-256 manifest, '
        'and RFC 3161 TSA timestamp.'
    )
    if summary.get('existing_courses'):
        desc += (
            f' Snapshot covers {summary["existing_courses"]} courses '
            f'({summary.get("kocw_hosted_videos", 0)} KOCW-hosted videos, '
            f'{summary.get("kocw_hosted_docs", 0)} docs, '
            f'{summary.get("caption_files", 0)} captions).'
        )

    meta = {
        'mediatype': 'web',
        'collection': 'opensource',
        'title': 'KOCW (Korea Open CourseWare) Phase 0 Metadata Archive (2026-12)',
        'creator': 'Korea Education and Research Information Service (KERIS)',
        'date': snap_date,
        'language': 'kor',
        'subject': ['KOCW', 'Korea Open CourseWare', 'WARC', 'webarchive', 'MOOC', 'metadata'],
        'source': 'https://www.kocw.net/',
        'description': desc,
    }

    if dry_run:
        print(f'IA target: https://archive.org/details/{identifier} ({len(targets)} files, {total_bytes / 1024 / 1024:.1f} MiB)')
        for p in targets:
            rel = p.relative_to(out_dir).as_posix()
            print(f'  {rel} ({p.stat().st_size} bytes)')
        return

    access = os.environ.get('IA_ACCESS')
    secret = os.environ.get('IA_SECRET')
    if not access or not secret:
        raise SystemExit('IA_ACCESS and IA_SECRET environment variables are required for upload-ia')

    session = get_session()
    for i, p in enumerate(targets):
        rel = p.relative_to(out_dir).as_posix()
        size = p.stat().st_size
        headers = {
            'authorization': f'LOW {access}:{secret}',
            'x-archive-queue-derive': '0',
            'Content-Length': str(size),
        }
        if i == 0:
            headers['x-archive-auto-make-bucket'] = '1'
            headers['x-archive-size-hint'] = str(total_bytes)
            for k, v in meta.items():
                for j, val in enumerate(v if isinstance(v, list) else [v]):
                    headers[f'x-archive-meta{j:02d}-{k}'] = 'uri(' + urllib.parse.quote(str(val)) + ')'
        url = f'https://s3.us.archive.org/{urllib.parse.quote(identifier)}/{urllib.parse.quote(rel, safe="/")}'

        for attempt in range(1, 11):
            try:
                with open(p, 'rb') as fh:
                    r = session.put(url, data=fh, headers=headers, timeout=600)
                if r.status_code in (200, 201):
                    break
                if r.status_code == 503 and attempt < 10:
                    wait = 60 * attempt
                    print(f'  IA 503 Slow Down for {rel}, retry {attempt} in {wait}s', flush=True)
                    time.sleep(wait)
                    continue
                raise RuntimeError(f'IA PUT failed for {rel}: HTTP {r.status_code} {r.text[:200]}')
            except requests.RequestException as e:
                if attempt == 10:
                    raise
                wait = 30 * attempt
                print(f'  IA network error for {rel} ({e}), retry {attempt} in {wait}s', flush=True)
                time.sleep(wait)
        print(f'[{i + 1}/{len(targets)}] uploaded {rel} ({size} bytes)', flush=True)

    print(f'IA UPLOAD COMPLETE: https://archive.org/details/{identifier}', flush=True)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description='Phase 0 KOCW discovery and ISO 28500 WARC 1.1 metadata crawler.')
    sub = p.add_subparsers(dest='command', required=True)

    p_smoke = sub.add_parser('smoke', help='Test WARC 1.1 output and parser on 5 sample courses.')
    p_smoke.add_argument('--out', type=Path, default=DEFAULT_OUT, help='Output directory (default: phase0)')

    p_disc = sub.add_parser('discover', help='Enumerate all KOCW kemIds across listings and catalog.')
    p_disc.add_argument('--out', type=Path, default=DEFAULT_OUT, help='Output directory (default: phase0)')
    p_disc.add_argument('--no-resolve', action='store_true', help='Skip search.do resolution of unmatched catalog rows')
    p_disc.add_argument('--seed', action='append', default=[], help='Optional local JSON seed file (repeatable)')

    p_crawl = sub.add_parser('crawl', help='Archive kemView.do pages into WARC 1.1 and courses.jsonl.')
    p_crawl.add_argument('--out', type=Path, default=DEFAULT_OUT, help='Output directory (default: phase0)')
    p_crawl.add_argument('--workers', type=int, default=8, help='Concurrent worker threads (default: 8)')

    p_sum = sub.add_parser('summarize', help='Generate scope/size summary, SHA-256 manifest, and RFC 3161 timestamp.')
    p_sum.add_argument('--out', type=Path, default=DEFAULT_OUT, help='Output directory (default: phase0)')
    p_sum.add_argument('--probe', type=int, default=100, help='Number of random lectures to size-probe (0 to skip)')

    p_ia = sub.add_parser('upload-ia', help='Upload Phase 0 WARCs, metadata, manifest, and timestamp to archive.org.')
    p_ia.add_argument('--out', type=Path, default=DEFAULT_OUT, help='Phase 0 directory (default: phase0)')
    p_ia.add_argument('--identifier', default=DEFAULT_IA_IDENTIFIER,
                      help=f'Internet Archive item identifier (default: {DEFAULT_IA_IDENTIFIER})')
    p_ia.add_argument('--dry-run', action='store_true', help='List files and target item without uploading')

    return p


def main():
    args = build_parser().parse_args()
    if args.command == 'smoke':
        cmd_smoke(args.out)
    elif args.command == 'discover':
        cmd_discover(args.out, resolve_unmatched=not args.no_resolve, seed_files=args.seed)
    elif args.command == 'crawl':
        if args.workers < 1:
            raise SystemExit('--workers must be >= 1')
        cmd_crawl(args.out, workers=args.workers)
    elif args.command == 'summarize':
        cmd_summarize(args.out, probe_n=max(0, args.probe))
    elif args.command == 'upload-ia':
        cmd_upload_ia(args.out, identifier=args.identifier, dry_run=args.dry_run)


if __name__ == '__main__':
    main()
