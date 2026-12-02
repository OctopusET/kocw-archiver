#!/usr/bin/env python3
"""Phase 1/2 sharded KOCW mirror producing RFC 8493 BagIt bags + HTTP-header WARC 1.1 provenance.

Reads phase0/courses.jsonl and mirrors KOCW-hosted docs, captions, thumbnails,
and MP4 lecture videos (resolved via POST /home/vod.do) into per-course BagIt
packages with header-only WARC 1.1 records (no MP4 byte duplication).
"""

import argparse
import datetime
import gzip
import hashlib
import html
import io
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
import uuid
import zlib
from collections import Counter
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from decimal import Decimal
from pathlib import Path

import requests
from requests.adapters import HTTPAdapter

UA = 'Mozilla/5.0 (X11; Linux x86_64) kocw-archiver/1.0'
WARC_CONFORMS_TO = 'https://iipc.github.io/warc-specifications/specifications/warc-format/warc-1.1/'
KOCW_HOST_RE = re.compile(r'(?:^|\.)(?:kocw\.net|kocw\.or\.kr|kinxcdn\.com)$', re.I)
VOD_URL = 'https://www.kocw.net/home/vod.do'
VALID_ONLY = {'all', 'docs', 'captions', 'thumbs', 'videos'}
TSA_URLS = ('http://timestamp.digicert.com', 'https://freetsa.org/tsr')
CHUNK_BYTES = 1024 * 1024  # 1 MiB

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


def utc_date() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%d')


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, 'rb') as fh:
        for chunk in iter(lambda: fh.read(CHUNK_BYTES), b''):
            h.update(chunk)
    return h.hexdigest()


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


def is_kocw_host(url: str) -> bool:
    if not url:
        return False
    if url.startswith('/'):
        return True
    host = urllib.parse.urlsplit(url).hostname or ''
    return bool(KOCW_HOST_RE.search(host))


def truncate_utf8(s: str, max_bytes: int) -> str:
    enc = s.encode('utf-8')
    if len(enc) <= max_bytes:
        return s
    return enc[:max_bytes].decode('utf-8', 'ignore').rstrip(' .-_')


def safe_name(name: str, fallback: str = 'file', max_bytes: int = 120) -> str:
    name = urllib.parse.unquote(name or '')
    name = re.sub(r'[\x00-\x1f/\\:*?"<>|]+', '_', name)
    name = re.sub(r'\s+', ' ', name).strip(' .')
    if not name or name in ('.', '..'):
        return fallback
    p = Path(name)
    ext = p.suffix if len(p.suffix.encode('utf-8')) <= 16 else ''
    stem = p.stem if ext else name
    stem = truncate_utf8(stem, max(16, max_bytes - len(ext.encode('utf-8'))))
    return (stem or fallback) + ext


def safe_url_filename(url: str, fallback: str) -> str:
    path = urllib.parse.urlsplit(url).path
    base = path.rsplit('/', 1)[-1]
    return safe_name(base, fallback=fallback)


def encode_bagit_path(rel_posix: str) -> str:
    return rel_posix.replace('%', '%25').replace('\r', '%0D').replace('\n', '%0A')


def decode_bagit_path(raw: str) -> str:
    return raw.replace('%0A', '\n').replace('%0a', '\n').replace('%0D', '\r').replace('%0d', '\r').replace('%25', '%')


def sanitize_tag_value(val: str) -> str:
    return ' '.join((val or '').replace('\r', ' ').replace('\n', ' ').split())


def format_size(nbytes: int) -> str:
    units = ('B', 'KiB', 'MiB', 'GiB', 'TiB')
    val = float(nbytes)
    for u in units:
        if val < 1024.0 or u == units[-1]:
            return f'{int(val)} B' if u == 'B' else f'{val:.2f} {u}'
        val /= 1024.0
    return f'{nbytes} B'


def ffprobe_duration(path: Path):
    """Return video duration in seconds via ffprobe, or None if invalid/unreadable."""
    try:
        proc = subprocess.run(
            ['ffprobe', '-v', 'error', '-show_entries', 'format=duration', '-of', 'csv=p=0', str(path)],
            capture_output=True, text=True, timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    out = proc.stdout.strip().splitlines()
    if not out:
        return None
    try:
        dur = float(out[0].strip())
    except ValueError:
        return None
    return dur if dur > 0 else None


class HeaderWarcWriter:
    """Append-safe ISO 28500 WARC 1.1 writer for per-course HTTP provenance headers."""

    def __init__(self, warc_path: Path, kem_id: int):
        self.warc_path = warc_path
        self.kem_id = kem_id
        self.fh = None
        self.warcinfo_id = None

    def _ensure_open(self):
        if self.fh is not None:
            return
        self.warc_path.parent.mkdir(parents=True, exist_ok=True)
        self.fh = open(self.warc_path, 'ab')
        self.warcinfo_id = f'<urn:uuid:{uuid.uuid4()}>'
        info_body = (
            'software: kocw_bagit.py/1.0\r\n'
            'format: WARC File Format 1.1\r\n'
            f'conformsTo: {WARC_CONFORMS_TO}\r\n'
            f'description: HTTP header provenance for kocw-{self.kem_id} (payload bytes stored in BagIt data/)\r\n'
        ).encode('utf-8')
        self._write_record([
            ('WARC-Type', 'warcinfo'),
            ('WARC-Date', utc_now()),
            ('WARC-Filename', self.warc_path.name),
            ('WARC-Record-ID', self.warcinfo_id),
            ('WARC-Block-Digest', f'sha256:{sha256_hex(info_body)}'),
            ('Content-Type', 'application/warc-fields'),
            ('Content-Length', str(len(info_body))),
        ], info_body)

    def _write_record(self, headers: list, payload: bytes):
        buf = io.BytesIO()
        buf.write(b'WARC/1.1\r\n')
        for k, v in headers:
            buf.write(f'{k}: {v}\r\n'.encode('utf-8'))
        buf.write(b'\r\n')
        buf.write(payload)
        buf.write(b'\r\n\r\n')
        gz = gzip.compress(buf.getvalue(), compresslevel=6)
        self.fh.write(gz)
        self.fh.flush()

    def _build_request_block(self, method: str, url: str, req_headers: dict, req_body: bytes) -> bytes:
        parsed = urllib.parse.urlsplit(url)
        path_q = parsed.path or '/'
        if parsed.query:
            path_q += '?' + parsed.query
        lines = [f'{method} {path_q} HTTP/1.1', f'Host: {parsed.netloc}']
        for k, v in req_headers.items():
            if k.lower() not in ('host', 'content-length'):
                lines.append(f'{k}: {v}')
        if req_body:
            lines.append(f'Content-Length: {len(req_body)}')
        return ('\r\n'.join(lines) + '\r\n\r\n').encode('utf-8') + req_body

    def write_full_exchange(self, method: str, url: str, req_headers: dict, req_body: bytes,
                            status: int, reason: str, resp_headers: list, resp_body: bytes,
                            remote_ip: str = '') -> str:
        """Write full HTTP request + response exchange (used for small endpoints like vod.do)."""
        self._ensure_open()
        req_block = self._build_request_block(method, url, req_headers, req_body)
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

        req_warc = [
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
            req_warc.append(('WARC-IP-Address', remote_ip))
        self._write_record(req_warc, req_block)

        resp_warc = [
            ('WARC-Type', 'response'),
            ('WARC-Target-URI', url),
            ('WARC-Date', now),
            ('WARC-Record-ID', resp_id),
            ('WARC-Concurrent-To', req_id),
            ('WARC-Warcinfo-ID', self.warcinfo_id),
            ('WARC-Block-Digest', f'sha256:{sha256_hex(resp_block)}'),
            ('WARC-Payload-Digest', f'sha256:{sha256_hex(resp_body)}'),
            ('Content-Type', 'application/http;msgtype=response'),
            ('Content-Length', str(len(resp_block))),
        ]
        if remote_ip:
            resp_warc.append(('WARC-IP-Address', remote_ip))
        self._write_record(resp_warc, resp_block)
        return resp_id

    def write_header_exchange(self, method: str, url: str, req_headers: dict,
                              status: int, reason: str, resp_headers: list,
                              remote_ip: str, payload_sha256: str, payload_bytes: int,
                              bagit_rel_path: str, duration_sec=None) -> str:
        """Write HTTP request + header-only truncated response + metadata record linking BagIt payload."""
        self._ensure_open()
        req_block = self._build_request_block(method, url, req_headers, b'')
        resp_head = (
            f'HTTP/1.1 {status} {reason or "OK"}\r\n'
            + ''.join(f'{k}: {v}\r\n' for k, v in resp_headers)
            + '\r\n'
        ).encode('latin-1', 'replace')

        now = utc_now()
        req_id = f'<urn:uuid:{uuid.uuid4()}>'
        resp_id = f'<urn:uuid:{uuid.uuid4()}>'
        meta_id = f'<urn:uuid:{uuid.uuid4()}>'

        req_warc = [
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
            req_warc.append(('WARC-IP-Address', remote_ip))
        self._write_record(req_warc, req_block)

        # WARC-Truncated: length marks omitted response body; payload bytes live in BagIt data/.
        resp_warc = [
            ('WARC-Type', 'response'),
            ('WARC-Target-URI', url),
            ('WARC-Date', now),
            ('WARC-Record-ID', resp_id),
            ('WARC-Concurrent-To', req_id),
            ('WARC-Warcinfo-ID', self.warcinfo_id),
            ('WARC-Truncated', 'length'),
            ('WARC-Block-Digest', f'sha256:{sha256_hex(resp_head)}'),
            ('WARC-Payload-Digest', f'sha256:{payload_sha256}'),
            ('Content-Type', 'application/http;msgtype=response'),
            ('Content-Length', str(len(resp_head))),
        ]
        if remote_ip:
            resp_warc.append(('WARC-IP-Address', remote_ip))
        self._write_record(resp_warc, resp_head)

        hdr_map = {k.lower(): v for k, v in resp_headers}
        meta_lines = [
            f'bagit-path: {bagit_rel_path}',
            f'payload-sha256: {payload_sha256}',
            f'payload-bytes: {payload_bytes}',
        ]
        for hkey, mkey in (
            ('content-length', 'http-content-length'),
            ('date', 'http-date'),
            ('etag', 'http-etag'),
            ('last-modified', 'http-last-modified'),
            ('content-type', 'http-content-type'),
        ):
            if hkey in hdr_map:
                meta_lines.append(f'{mkey}: {sanitize_tag_value(hdr_map[hkey])}')
        if duration_sec is not None:
            meta_lines.append(f'ffprobe-duration-sec: {duration_sec:.3f}')
        meta_body = ('\r\n'.join(meta_lines) + '\r\n').encode('utf-8')

        self._write_record([
            ('WARC-Type', 'metadata'),
            ('WARC-Target-URI', url),
            ('WARC-Date', now),
            ('WARC-Record-ID', meta_id),
            ('WARC-Concurrent-To', resp_id),
            ('WARC-Warcinfo-ID', self.warcinfo_id),
            ('WARC-Block-Digest', f'sha256:{sha256_hex(meta_body)}'),
            ('Content-Type', 'application/warc-fields'),
            ('Content-Length', str(len(meta_body))),
        ], meta_body)
        return resp_id

    def close(self):
        if self.fh is not None:
            self.fh.close()
            self.fh = None


def validate_header_warc(warc_path: Path, manifest_digests=None):
    """Validate every gzip member in a WARC 1.1 file and cross-check truncated payload digests."""
    raw = warc_path.read_bytes()
    pos = 0
    records = 0
    types = Counter()
    errors = []
    truncated_digests = {}

    while pos < len(raw):
        dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
        try:
            rec = dec.decompress(raw[pos:])
        except zlib.error as e:
            errors.append(f'{warc_path.name}: gzip error at offset {pos}: {e}')
            break
        consumed = len(raw[pos:]) - len(dec.unused_data)
        if consumed <= 0:
            errors.append(f'{warc_path.name}: stalled decompression at offset {pos}')
            break
        pos += consumed

        try:
            hdr_end = rec.index(b'\r\n\r\n')
        except ValueError:
            errors.append(f'{warc_path.name}: missing WARC header delimiter in record {records + 1}')
            continue
        hdr_lines = rec[:hdr_end].decode('utf-8', 'replace').split('\r\n')
        if hdr_lines[0] != 'WARC/1.1':
            errors.append(f'{warc_path.name}: bad WARC version {hdr_lines[0]!r}')
            continue
        hdrs = {}
        for line in hdr_lines[1:]:
            if ': ' in line:
                k, v = line.split(': ', 1)
                hdrs[k] = v

        clen = int(hdrs.get('Content-Length', '-1'))
        block = rec[hdr_end + 4:hdr_end + 4 + clen]
        if len(block) != clen:
            errors.append(f'{warc_path.name}: record {records + 1} length mismatch ({len(block)} != {clen})')
        if rec[hdr_end + 4 + clen:] != b'\r\n\r\n':
            errors.append(f'{warc_path.name}: record {records + 1} missing CRLFCRLF terminator')
        expected_blk = f'sha256:{sha256_hex(block)}'
        if hdrs.get('WARC-Block-Digest') != expected_blk:
            errors.append(f'{warc_path.name}: record {records + 1} WARC-Block-Digest mismatch')

        wtype = hdrs.get('WARC-Type', '')
        if wtype == 'response':
            pdig = hdrs.get('WARC-Payload-Digest', '')
            if hdrs.get('WARC-Truncated') == 'length':
                if not re.fullmatch(r'sha256:[0-9a-f]{64}', pdig):
                    errors.append(f'{warc_path.name}: invalid WARC-Payload-Digest {pdig!r}')
                else:
                    truncated_digests[hdrs.get('WARC-Record-ID', '')] = pdig.split(':', 1)[1]
            else:
                try:
                    http_end = block.index(b'\r\n\r\n')
                    payload = block[http_end + 4:]
                    if pdig != f'sha256:{sha256_hex(payload)}':
                        errors.append(f'{warc_path.name}: record {records + 1} WARC-Payload-Digest mismatch')
                except ValueError:
                    errors.append(f'{warc_path.name}: response record {records + 1} missing HTTP header delimiter')
        elif wtype == 'metadata':
            fields = {}
            for line in block.decode('utf-8', 'replace').split('\r\n'):
                if ': ' in line:
                    k, v = line.split(': ', 1)
                    fields[k.strip()] = v.strip()
            conc = hdrs.get('WARC-Concurrent-To', '')
            m_sha = fields.get('payload-sha256')
            m_path = fields.get('bagit-path')
            if conc in truncated_digests and m_sha and truncated_digests[conc] != m_sha:
                errors.append(f'{warc_path.name}: metadata payload-sha256 disagrees with response WARC-Payload-Digest')
            if manifest_digests is not None and m_path and m_sha and m_path in manifest_digests:
                if manifest_digests[m_path] != m_sha:
                    errors.append(f'{warc_path.name}: metadata digest mismatch for {m_path}')

        records += 1
        types[wtype] += 1

    return records, dict(types), errors


def resolve_vod_url(session: requests.Session, warc: HeaderWarcWriter, loc: str, timeout: int = 30, retries: int = 3):
    """POST /home/vod.do to decrypt an encrypted lecture loc into its MP4 URL and record the exchange."""
    req_headers = {
        'User-Agent': UA,
        'Accept-Encoding': 'identity',
        'Content-Type': 'application/x-www-form-urlencoded',
    }
    req_body = urllib.parse.urlencode({'l': loc, 't': 'm'}).encode('utf-8')
    last_err = None
    for attempt in range(retries):
        try:
            r = session.post(VOD_URL, data=req_body, headers=req_headers, timeout=timeout, allow_redirects=True)
            raw_hdrs = list(r.headers.items())
            if getattr(r.raw, 'headers', None) is not None and hasattr(r.raw.headers, 'items'):
                raw_hdrs = list(r.raw.headers.items())
            host = urllib.parse.urlsplit(r.url).hostname or ''
            warc.write_full_exchange(
                'POST', r.url, req_headers, req_body,
                r.status_code, r.reason, raw_hdrs, r.content, resolve_ip(host),
            )
            vurl = r.content.decode('utf-8', 'replace').strip()
            if r.status_code != 200 or not vurl.startswith(('http://', 'https://')):
                raise RuntimeError(f'vod.do returned HTTP {r.status_code} ({vurl[:80]!r})')
            return vurl
        except Exception as e:
            last_err = e
            if attempt < retries - 1:
                time.sleep(2 * (attempt + 1))
    raise last_err


def download_file(session: requests.Session, url: str, dest: Path, part: Path,
                  is_video: bool = False, timeout: int = 60, retries: int = 3) -> dict:
    """Download url with HTTP Range resume, exact Content-Length check, and ffprobe sanity check for videos."""
    if dest.exists() and dest.stat().st_size > 0:
        if not is_video or ffprobe_duration(dest) is not None:
            return {'skipped': True, 'bytes': dest.stat().st_size}

    part.parent.mkdir(parents=True, exist_ok=True)
    last_err = None
    for attempt in range(retries):
        try:
            existing = part.stat().st_size if part.exists() else 0
            req_hdrs = {'User-Agent': UA, 'Accept-Encoding': 'identity'}
            if existing > 0:
                req_hdrs['Range'] = f'bytes={existing}-'

            with session.get(url, headers=req_hdrs, stream=True, timeout=timeout, allow_redirects=True) as r:
                raw_hdrs = list(r.headers.items())
                if getattr(r.raw, 'headers', None) is not None and hasattr(r.raw.headers, 'items'):
                    raw_hdrs = list(r.raw.headers.items())
                final_url = r.url
                status = r.status_code
                reason = r.reason or 'OK'

                if status == 416 and existing > 0:
                    # Check whether the .part file is already complete or stale.
                    cr = r.headers.get('Content-Range', '')
                    m = re.search(r'/(\d+)$', cr)
                    if m and int(m.group(1)) == existing:
                        expected_total = existing
                        hr = session.head(url, headers={'User-Agent': UA}, timeout=timeout, allow_redirects=True)
                        if hr.status_code == 200:
                            status, reason = hr.status_code, hr.reason or 'OK'
                            raw_hdrs = list(hr.headers.items())
                            final_url = hr.url
                    else:
                        part.unlink(missing_ok=True)
                        raise RuntimeError(f'HTTP 416 Range Not Satisfiable (restarting): {url}')
                elif status == 206:
                    cr = r.headers.get('Content-Range', '')
                    m = re.match(r'bytes\s+(\d+)-(\d+)/(\d+|\*)', cr, re.I)
                    if not m or int(m.group(1)) != existing:
                        part.unlink(missing_ok=True)
                        raise RuntimeError(f'unexpected Content-Range {cr!r} for offset {existing}')
                    expected_total = int(m.group(3)) if m.group(3).isdigit() else None
                    with open(part, 'ab') as fh:
                        for chunk in r.iter_content(chunk_size=CHUNK_BYTES):
                            if chunk:
                                fh.write(chunk)
                elif status == 200:
                    cl = r.headers.get('Content-Length')
                    expected_total = int(cl) if cl and cl.isdigit() else None
                    with open(part, 'wb') as fh:
                        for chunk in r.iter_content(chunk_size=CHUNK_BYTES):
                            if chunk:
                                fh.write(chunk)
                else:
                    raise RuntimeError(f'HTTP {status} {reason} for {url}')

            actual_size = part.stat().st_size
            if expected_total is not None and actual_size != expected_total:
                raise RuntimeError(f'Content-Length mismatch: got {actual_size}, expected {expected_total}')
            if actual_size == 0:
                part.unlink(missing_ok=True)
                raise RuntimeError(f'empty response for {url}')

            dur = None
            if is_video:
                dur = ffprobe_duration(part)
                if dur is None:
                    part.unlink(missing_ok=True)
                    raise RuntimeError(f'ffprobe duration check failed for {url}')

            digest = sha256_file(part)
            dest.parent.mkdir(parents=True, exist_ok=True)
            os.replace(part, dest)
            host = urllib.parse.urlsplit(final_url).hostname or ''
            return {
                'skipped': False,
                'url': final_url,
                'req_headers': req_hdrs,
                'status': status,
                'reason': reason,
                'resp_headers': raw_hdrs,
                'remote_ip': resolve_ip(host),
                'bytes': actual_size,
                'sha256': digest,
                'duration_sec': dur,
            }
        except Exception as e:
            last_err = e
            if attempt < retries - 1:
                time.sleep(2 * (attempt + 1))
    raise last_err


HTML_ENTITY_RE = re.compile(r'&(?:#\d+|#x[0-9a-fA-F]+|[A-Za-z][A-Za-z0-9]*);')
URL_PREFIX_RE = re.compile(r'^(?:https?://|/)', re.I)


def normalize_asset_url(raw_url: str) -> str:
    """Decode semicolon-terminated HTML entities and resolve absolute or root-relative URLs."""
    cleaned = HTML_ENTITY_RE.sub(lambda m: html.unescape(m.group(0)), (raw_url or '').strip())
    if not cleaned or not URL_PREFIX_RE.match(cleaned):
        return ''
    return urllib.parse.urljoin('https://www.kocw.net', cleaned)


def plan_course_assets(course: dict, only: set) -> dict:
    """Extract deduplicated KOCW-hosted asset download targets for one course."""
    plan = {'docs': [], 'captions': [], 'thumbs': [], 'videos': []}

    if 'docs' in only:
        seen = set()
        for idx, d in enumerate(course.get('docs') or [], 1):
            url = normalize_asset_url(d.get('url'))
            if not url:
                continue
            hosted = d.get('kocw_hosted')
            if hosted is None:
                hosted = is_kocw_host(url)
            if not hosted:
                continue
            if url in seen:
                continue
            seen.add(url)
            fname = f'{len(plan["docs"]) + 1:03d}-{safe_url_filename(url, f"doc_{idx:03d}")}'
            plan['docs'].append({'url': url, 'rel': f'data/docs/{fname}'})

    if 'captions' in only:
        seen = set()
        raw_caps = list(course.get('captions') or [])
        for lec in course.get('lectures') or []:
            if lec.get('captionUrl'):
                raw_caps.append(lec['captionUrl'])
        for idx, raw_url in enumerate(raw_caps, 1):
            url = normalize_asset_url(raw_url)
            if not url or not is_kocw_host(url) or url in seen:
                continue
            seen.add(url)
            fname = f'{len(plan["captions"]) + 1:03d}-{safe_url_filename(url, f"caption_{idx:03d}.vtt")}'
            plan['captions'].append({'url': url, 'rel': f'data/captions/{fname}'})

    if 'thumbs' in only:
        url = normalize_asset_url(course.get('thumbnail'))
        if url and 'vod.png' not in url and is_kocw_host(url):
            fname = safe_url_filename(url, 'thumbnail.jpg')
            plan['thumbs'].append({'url': url, 'rel': f'data/thumbnail/{fname}'})

    if 'videos' in only:
        for idx, lec in enumerate(course.get('lectures') or [], 1):
            loc = (lec.get('loc') or '').strip()
            if not loc:
                continue
            num = int(lec.get('num') or idx)
            lid = int(lec.get('lectureId') or 0)
            stem = safe_name(lec.get('title') or f'lecture_{num}', fallback=f'lecture_{num}', max_bytes=100)
            if stem.lower().endswith('.mp4'):
                stem = stem[:-4]
            fname = f'{num:03d}-{lid}-{stem}.mp4'
            plan['videos'].append({'loc': loc, 'rel': f'data/videos/{fname}'})

    return plan


def finalize_bag(bag_dir: Path, course: dict, scope_label: str):
    """Write RFC 8493 bagit.txt, bag-info.txt, manifest-sha256.txt, and tagmanifest-sha256.txt."""
    data_dir = bag_dir / 'data'
    data_dir.mkdir(parents=True, exist_ok=True)

    bagit_txt = bag_dir / 'bagit.txt'
    bagit_txt.write_text('BagIt-Version: 1.0\nTag-File-Character-Encoding: UTF-8\n', encoding='utf-8')

    payload_files = sorted(
        (p for p in data_dir.rglob('*') if p.is_file()),
        key=lambda p: p.relative_to(bag_dir).as_posix(),
    )
    total_bytes = 0
    manifest_lines = []
    for p in payload_files:
        total_bytes += p.stat().st_size
        rel = encode_bagit_path(p.relative_to(bag_dir).as_posix())
        manifest_lines.append(f'{sha256_file(p)}  {rel}')
    (bag_dir / 'manifest-sha256.txt').write_text('\n'.join(manifest_lines) + '\n', encoding='utf-8')

    kem_id = course['kemId']
    desc = sanitize_tag_value(
        f'{course.get("title", "")} ({course.get("univ", "")}, {course.get("prof", "")}, {course.get("term", "")})'
    )
    info_fields = [
        ('Source-Organization', 'KOCW (Korea Open CourseWare)'),
        ('External-Identifier', f'kocw:{kem_id}'),
        ('External-Description', desc),
        ('Bagging-Date', utc_date()),
        ('Payload-Oxum', f'{total_bytes}.{len(payload_files)}'),
        ('Bag-Size', format_size(total_bytes)),
        ('Bag-Software-Agent', 'kocw-archiver/1.0 (https://github.com/OctopusET/kocw-archiver)'),
        ('KOCW-Kem-Id', str(kem_id)),
        ('KOCW-URL', f'https://www.kocw.net/home/search/kemView.do?kemId={kem_id}'),
        ('KOCW-License', sanitize_tag_value(course.get('license') or 'NONE')),
        ('KOCW-Scope', sanitize_tag_value(scope_label)),
    ]
    info_text = ''.join(f'{k}: {v}\n' for k, v in info_fields if v)
    (bag_dir / 'bag-info.txt').write_text(info_text, encoding='utf-8')

    # List all tag files outside data/ except tagmanifest-sha256.txt and detached timestamp proofs.
    skip_suffixes = ('.tsq', '.tsr', '.ots')
    tag_files = sorted(
        (
            p for p in bag_dir.rglob('*')
            if p.is_file()
            and data_dir not in p.parents
            and p.name != 'tagmanifest-sha256.txt'
            and not p.name.endswith(skip_suffixes)
        ),
        key=lambda p: p.relative_to(bag_dir).as_posix(),
    )
    tag_lines = []
    for p in tag_files:
        rel = encode_bagit_path(p.relative_to(bag_dir).as_posix())
        tag_lines.append(f'{sha256_file(p)}  {rel}')
    (bag_dir / 'tagmanifest-sha256.txt').write_text('\n'.join(tag_lines) + '\n', encoding='utf-8')

    return {'files': len(payload_files), 'bytes': total_bytes, 'tag_files': len(tag_files)}


def parse_manifest_file(path: Path) -> tuple[dict, list[str]]:
    entries = {}
    errors = []
    for lineno, raw in enumerate(path.read_text(encoding='utf-8').splitlines(), 1):
        if not raw.strip():
            continue
        m = re.match(r'^([0-9a-fA-F]{64})[ \t]+(.+)$', raw)
        if not m:
            errors.append(f'{path.name}:{lineno}: malformed manifest line')
            continue
        digest = m.group(1).lower()
        rel = decode_bagit_path(m.group(2))
        if rel.startswith('/') or '..' in Path(rel).parts:
            errors.append(f'{path.name}:{lineno}: unsafe path {rel!r}')
            continue
        if rel in entries:
            errors.append(f'{path.name}:{lineno}: duplicate entry {rel!r}')
            continue
        entries[rel] = digest
    return entries, errors


def verify_bag(bag_dir: Path) -> tuple[bool, list[str], dict]:
    """Validate RFC 8493 BagIt structure, SHA-256 manifests, Payload-Oxum, and WARC 1.1 headers."""
    errors = []
    stats = {'payload_files': 0, 'payload_bytes': 0, 'tag_files': 0, 'warc_records': 0}

    bagit_txt = bag_dir / 'bagit.txt'
    if not bagit_txt.is_file():
        errors.append('missing bagit.txt')
    else:
        lines = bagit_txt.read_text(encoding='utf-8').splitlines()
        if lines[:2] != ['BagIt-Version: 1.0', 'Tag-File-Character-Encoding: UTF-8']:
            errors.append(f'invalid bagit.txt header: {lines[:2]!r}')

    data_dir = bag_dir / 'data'
    if not data_dir.is_dir():
        errors.append('missing data/ directory')

    manifest_path = bag_dir / 'manifest-sha256.txt'
    manifest = {}
    if not manifest_path.is_file():
        errors.append('missing manifest-sha256.txt')
    else:
        manifest, m_errs = parse_manifest_file(manifest_path)
        errors.extend(m_errs)
        for rel, expected in manifest.items():
            if not rel.startswith('data/'):
                errors.append(f'manifest-sha256.txt entry outside data/: {rel}')
                continue
            fpath = bag_dir / rel
            if not fpath.is_file():
                errors.append(f'missing payload file: {rel}')
                continue
            stats['payload_files'] += 1
            stats['payload_bytes'] += fpath.stat().st_size
            actual = sha256_file(fpath)
            if actual != expected:
                errors.append(f'payload checksum mismatch: {rel}')

        if data_dir.is_dir():
            on_disk = {p.relative_to(bag_dir).as_posix() for p in data_dir.rglob('*') if p.is_file()}
            extra = sorted(on_disk - set(manifest))
            for rel in extra:
                errors.append(f'unmanifested payload file: {rel}')

    bag_info = bag_dir / 'bag-info.txt'
    if bag_info.is_file():
        for line in bag_info.read_text(encoding='utf-8').splitlines():
            if line.startswith('Payload-Oxum:'):
                oxum = line.split(':', 1)[1].strip()
                expected_oxum = f'{stats["payload_bytes"]}.{stats["payload_files"]}'
                if oxum != expected_oxum:
                    errors.append(f'Payload-Oxum mismatch: declared {oxum}, actual {expected_oxum}')

    tagmanifest_path = bag_dir / 'tagmanifest-sha256.txt'
    if not tagmanifest_path.is_file():
        errors.append('missing tagmanifest-sha256.txt')
    else:
        tag_entries, t_errs = parse_manifest_file(tagmanifest_path)
        errors.extend(t_errs)
        for required_tag in ('bagit.txt', 'bag-info.txt', 'manifest-sha256.txt'):
            if required_tag not in tag_entries:
                errors.append(f'tagmanifest-sha256.txt missing {required_tag}')
        for rel, expected in tag_entries.items():
            fpath = bag_dir / rel
            if not fpath.is_file():
                errors.append(f'missing tag file: {rel}')
                continue
            stats['tag_files'] += 1
            if sha256_file(fpath) != expected:
                errors.append(f'tag checksum mismatch: {rel}')

        warc_path = bag_dir / 'warc' / 'headers.warc.gz'
        if warc_path.is_file():
            if 'warc/headers.warc.gz' not in tag_entries:
                errors.append('warc/headers.warc.gz not covered by tagmanifest-sha256.txt')
            nrec, _, w_errs = validate_header_warc(warc_path, manifest_digests=manifest)
            stats['warc_records'] = nrec
            errors.extend(w_errs)

    return len(errors) == 0, errors, stats


def stamp_file(target: Path, mode: str):
    """Apply RFC 3161 (openssl ts) and/or OpenTimestamps (ots) timestamp proofs to target."""
    if mode in ('rfc3161', 'both'):
        tsq = target.with_name(target.name + '.tsq')
        tsr = target.with_name(target.name + '.tsr')
        if not shutil.which('openssl'):
            print('RFC 3161 skipped: openssl not found', file=sys.stderr)
        else:
            try:
                subprocess.run(
                    ['openssl', 'ts', '-query', '-data', str(target), '-sha256', '-cert', '-out', str(tsq)],
                    check=True, capture_output=True,
                )
                stamped = False
                for tsa_url in TSA_URLS:
                    try:
                        r = requests.post(
                            tsa_url, data=tsq.read_bytes(),
                            headers={'Content-Type': 'application/timestamp-query'}, timeout=20,
                        )
                        if r.status_code == 200 and len(r.content) > 100:
                            tsr.write_bytes(r.content)
                            print(f'RFC 3161 timestamp saved: {tsr} ({tsa_url})', flush=True)
                            stamped = True
                            break
                    except Exception as e:
                        print(f'TSA {tsa_url} failed: {e}', file=sys.stderr)
                if not stamped:
                    print(f'RFC 3161 failed for all TSAs on {target}', file=sys.stderr)
            except subprocess.CalledProcessError as e:
                print(f'openssl ts failed: {e}', file=sys.stderr)

    if mode in ('ots', 'both'):
        if not shutil.which('ots'):
            print('OpenTimestamps skipped: ots not found', file=sys.stderr)
        else:
            try:
                subprocess.run(['ots', 'stamp', str(target)], check=True, capture_output=True, text=True)
                print(f'OpenTimestamps proof saved: {target}.ots', flush=True)
            except subprocess.CalledProcessError as e:
                print(f'ots stamp failed: {e.stderr.strip()}', file=sys.stderr)


def write_collection_manifest(out_dir: Path) -> Path:
    """Write a top-level SHA-256 manifest committing every bag's tagmanifest-sha256.txt."""
    tagmanifests = sorted(out_dir.glob('kocw-*/tagmanifest-sha256.txt'))
    manifest_path = out_dir / 'collection-manifest-sha256.txt'
    lines = []
    for p in tagmanifests:
        rel = p.relative_to(out_dir).as_posix()
        lines.append(f'{sha256_file(p)}  {rel}')
    manifest_path.write_text('\n'.join(lines) + ('\n' if lines else ''), encoding='utf-8')
    return manifest_path


def parse_shard(spec: str) -> tuple[int, int]:
    m = re.fullmatch(r'(\d+)/(\d+)', spec.strip())
    if not m:
        raise SystemExit(f'Invalid --shard {spec!r}: expected K/N (1-indexed, e.g. 1/8)')
    k, n = int(m.group(1)), int(m.group(2))
    if n < 1 or k < 1 or k > n:
        raise SystemExit(f'Invalid --shard {spec!r}: require 1 <= K <= N')
    return k, n


def parse_kem_range(spec: str) -> tuple[int | None, int | None]:
    if ':' not in spec:
        raise SystemExit(f'Invalid --kem-range {spec!r}: expected MIN:MAX')
    lo_s, hi_s = spec.split(':', 1)
    lo = int(lo_s) if lo_s.strip() else None
    hi = int(hi_s) if hi_s.strip() else None
    if lo is not None and hi is not None and lo > hi:
        raise SystemExit(f'Invalid --kem-range {spec!r}: MIN > MAX')
    return lo, hi


def parse_only(spec: str) -> set[str]:
    parts = {p.strip().lower() for p in spec.split(',') if p.strip()}
    if not parts or not parts.issubset(VALID_ONLY):
        raise SystemExit(f'Invalid --only {spec!r}: choose from {sorted(VALID_ONLY)}')
    if 'all' in parts:
        return {'docs', 'captions', 'thumbs', 'videos'}
    return parts


BYTE_UNITS = {
    '': 1,
    'b': 1,
    'k': 1024,
    'kib': 1024,
    'm': 1024 ** 2,
    'mib': 1024 ** 2,
    'g': 1024 ** 3,
    'gib': 1024 ** 3,
    't': 1024 ** 4,
    'tib': 1024 ** 4,
    'p': 1024 ** 5,
    'pib': 1024 ** 5,
    'kb': 1000,
    'mb': 1000 ** 2,
    'gb': 1000 ** 3,
    'tb': 1000 ** 4,
    'pb': 1000 ** 5,
}


def parse_byte_size(spec: str) -> int:
    """Parse human-readable byte size: K/KiB..P/PiB (1024^n), KB..PB (1000^n), or raw bytes."""
    m = re.fullmatch(r'(\d+(?:\.\d+)?)\s*([a-zA-Z]*)', (spec or '').strip())
    if not m:
        raise SystemExit(f'Invalid --max-bytes {spec!r}: expected size like 5.5T, 500G, 100MB, or 1024')
    num_s, unit_s = m.group(1), m.group(2).lower()
    mult = BYTE_UNITS.get(unit_s)
    if mult is None:
        raise SystemExit(
            f'Invalid --max-bytes unit {m.group(2)!r}: use B, K/KiB..P/PiB (1024^n), or KB..PB (1000^n)'
        )
    total = int(Decimal(num_s) * mult)
    if total <= 0:
        raise SystemExit(f'Invalid --max-bytes {spec!r}: must be > 0')
    return total


def course_views(course: dict) -> int:
    raw = (course.get('listing') or {}).get('viewCount')
    if raw is None or raw == '':
        raw = course.get('views')
    if raw is None:
        return 0
    if isinstance(raw, int):
        return max(0, raw)
    cleaned = re.sub(r'[,\s]+', '', str(raw))
    return int(cleaned) if cleaned.isdigit() else 0


def existing_payload_bytes(out_dir: Path) -> int:
    """Sum existing BagIt payload bytes under out_dir/kocw-*/data."""
    if not out_dir.is_dir():
        return 0
    total = 0
    for bag in out_dir.iterdir():
        data_dir = bag / 'data'
        if bag.is_dir() and bag.name.startswith('kocw-') and data_dir.is_dir():
            for p in data_dir.rglob('*'):
                if p.is_file():
                    total += p.stat().st_size
    return total


class ByteBudget:
    """Thread-safe cumulative payload byte budget tracker."""

    def __init__(self, limit_bytes: int, initial_bytes: int = 0):
        self.limit = limit_bytes
        self.used = initial_bytes
        self.lock = threading.Lock()

    def add(self, nbytes: int) -> int:
        with self.lock:
            self.used += nbytes
            return self.used

    def exceeded(self) -> bool:
        with self.lock:
            return self.used >= self.limit

    def snapshot(self) -> tuple[int, int]:
        with self.lock:
            return self.used, self.limit


def load_courses(courses_path: Path, license_mode: str, shard, kem_range, limit: int | None,
                 order: str = 'kemid') -> list[dict]:
    if not courses_path.is_file():
        raise SystemExit(f'Courses file not found: {courses_path}')
    by_id = {}
    with open(courses_path, encoding='utf-8') as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            obj = json.loads(line)
            if obj.get('exists') is False:
                continue
            by_id[int(obj['kemId'])] = obj

    selected = []
    for kem_id in sorted(by_id):
        c = by_id[kem_id]
        if license_mode == 'open' and c.get('license_type') not in ('CC', 'KOGL'):
            continue
        if kem_range is not None:
            lo, hi = kem_range
            if lo is not None and kem_id < lo:
                continue
            if hi is not None and kem_id > hi:
                continue
        if shard is not None:
            k, n = shard
            if (kem_id % n) != (k - 1):
                continue
        selected.append(c)

    if order == 'views':
        selected.sort(key=lambda c: (-course_views(c), int(c['kemId'])))
    else:
        selected.sort(key=lambda c: int(c['kemId']))

    if limit is not None:
        selected = selected[:limit]
    return selected


def mirror_course(course: dict, out_dir: Path, only: set[str], timestamp: str, stamp_each_bag: bool,
                  err_lock: threading.Lock, budget: ByteBudget | None = None) -> dict:
    kem_id = int(course['kemId'])
    if budget is not None and budget.exceeded():
        return {'kemId': kem_id, 'skipped_empty': True, 'budget_stopped': True,
                'downloaded': 0, 'skipped': 0, 'errors': 0}

    plan = plan_course_assets(course, only)
    total_assets = sum(len(v) for v in plan.values())
    if only != {'docs', 'captions', 'thumbs', 'videos'} and total_assets == 0:
        return {'kemId': kem_id, 'skipped_empty': True, 'budget_stopped': False,
                'downloaded': 0, 'skipped': 0, 'errors': 0}

    bag_dir = out_dir / f'kocw-{kem_id}'
    data_dir = bag_dir / 'data'
    tmp_dir = out_dir / '.tmp' / str(kem_id)
    data_dir.mkdir(parents=True, exist_ok=True)

    course_json = data_dir / 'course.json'
    course_json.write_text(json.dumps(course, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')

    session = get_session()
    warc = HeaderWarcWriter(bag_dir / 'warc' / 'headers.warc.gz', kem_id)
    downloaded = 0
    skipped = 0
    errors = 0
    budget_stopped = False

    def log_err(kind: str, ref: str, exc: Exception):
        nonlocal errors
        errors += 1
        with err_lock:
            with open(out_dir / 'errors.jsonl', 'a', encoding='utf-8') as ef:
                ef.write(json.dumps({
                    'kemId': kem_id,
                    'kind': kind,
                    'ref': ref,
                    'error': str(exc),
                    'date': utc_now(),
                }, ensure_ascii=False) + '\n')

    try:
        for kind in ('docs', 'captions', 'thumbs'):
            if budget_stopped:
                break
            for item in plan[kind]:
                dest = bag_dir / item['rel']
                if dest.exists() and dest.stat().st_size > 0:
                    skipped += 1
                    continue
                if budget is not None and budget.exceeded():
                    budget_stopped = True
                    break
                part = tmp_dir / (Path(item['rel']).name + '.part')
                try:
                    res = download_file(session, item['url'], dest, part, is_video=False)
                    if res['skipped']:
                        skipped += 1
                    else:
                        downloaded += 1
                        if budget is not None:
                            budget.add(res['bytes'])
                        warc.write_header_exchange(
                            'GET', res['url'], res['req_headers'],
                            res['status'], res['reason'], res['resp_headers'],
                            res['remote_ip'], res['sha256'], res['bytes'], item['rel'],
                        )
                except Exception as e:
                    log_err(kind, item['url'], e)

        if not budget_stopped:
            for item in plan['videos']:
                dest = bag_dir / item['rel']
                part = tmp_dir / (Path(item['rel']).name + '.part')
                if dest.exists() and dest.stat().st_size > 0 and ffprobe_duration(dest) is not None:
                    skipped += 1
                    continue
                if budget is not None and budget.exceeded():
                    budget_stopped = True
                    break
                try:
                    vurl = resolve_vod_url(session, warc, item['loc'])
                    res = download_file(session, vurl, dest, part, is_video=True, timeout=120)
                    if res['skipped']:
                        skipped += 1
                    else:
                        downloaded += 1
                        if budget is not None:
                            budget.add(res['bytes'])
                        warc.write_header_exchange(
                            'GET', res['url'], res['req_headers'],
                            res['status'], res['reason'], res['resp_headers'],
                            res['remote_ip'], res['sha256'], res['bytes'], item['rel'],
                            duration_sec=res['duration_sec'],
                        )
                except Exception as e:
                    log_err('videos', item['rel'], e)
    finally:
        warc.close()
        if tmp_dir.is_dir():
            try:
                tmp_dir.rmdir()
            except OSError:
                pass

    scope_label = ','.join(sorted(only))
    bag_stats = finalize_bag(bag_dir, course, scope_label)
    if timestamp != 'none' and stamp_each_bag:
        stamp_file(bag_dir / 'tagmanifest-sha256.txt', timestamp)

    return {
        'kemId': kem_id,
        'skipped_empty': False,
        'budget_stopped': budget_stopped,
        'downloaded': downloaded,
        'skipped': skipped,
        'errors': errors,
        'bag_files': bag_stats['files'],
        'bag_bytes': bag_stats['bytes'],
    }


def cmd_verify(out_dir: Path, timestamp: str, stamp_each_bag: bool):
    if not out_dir.is_dir():
        raise SystemExit(f'Directory not found: {out_dir}')
    if (out_dir / 'bagit.txt').is_file():
        bags = [out_dir]
    else:
        bags = sorted(p for p in out_dir.iterdir() if p.is_dir() and (p / 'bagit.txt').is_file())

    if not bags:
        raise SystemExit(f'No BagIt bags found in {out_dir}')

    passed = 0
    failed = 0
    for bag in bags:
        ok, errs, stats = verify_bag(bag)
        if ok:
            passed += 1
            print(
                f'PASS {bag.name}: {stats["payload_files"]} payload files '
                f'({format_size(stats["payload_bytes"])}), {stats["tag_files"]} tag files, '
                f'{stats["warc_records"]} WARC records'
            )
            if timestamp != 'none' and (stamp_each_bag or len(bags) == 1):
                stamp_file(bag / 'tagmanifest-sha256.txt', timestamp)
        else:
            failed += 1
            print(f'FAIL {bag.name}:')
            for e in errs:
                print(f'  - {e}')

    if timestamp != 'none' and not stamp_each_bag and len(bags) > 1 and failed == 0:
        cm = write_collection_manifest(out_dir)
        stamp_file(cm, timestamp)

    print(f'Verify summary: {passed} passed, {failed} failed')
    if failed:
        sys.exit(1)


def cmd_smoke(out_dir: Path):
    """Offline end-to-end smoke test for RFC 8493 BagIt packaging, header WARC 1.1, and tamper detection."""
    kem_id = 999999
    bag_dir = out_dir / f'kocw-{kem_id}'
    data_dir = bag_dir / 'data'
    (data_dir / 'docs').mkdir(parents=True, exist_ok=True)
    (data_dir / 'captions').mkdir(parents=True, exist_ok=True)
    (data_dir / 'videos').mkdir(parents=True, exist_ok=True)

    sample_course = {
        'kemId': kem_id,
        'title': 'Smoke Test Course',
        'univ': 'Test University',
        'prof': 'Test Instructor',
        'term': '2026-1',
        'license': 'https://creativecommons.org/licenses/by-nc-nd/2.0/kr/',
        'license_type': 'CC',
        'exists': True,
    }
    (data_dir / 'course.json').write_text(json.dumps(sample_course, indent=2) + '\n', encoding='utf-8')

    doc_bytes = b'%PDF-1.4\n% smoke test syllabus\n'
    cap_bytes = b'WEBVTT\n\n00:00:00.000 --> 00:00:02.000\nHello KOCW\n'
    vid_bytes = b'\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isomsmoke-payload'

    doc_path = data_dir / 'docs' / '001-syllabus.pdf'
    cap_path = data_dir / 'captions' / '001-lec01.vtt'
    vid_path = data_dir / 'videos' / '001-1001-intro.mp4'
    doc_path.write_bytes(doc_bytes)
    cap_path.write_bytes(cap_bytes)
    vid_path.write_bytes(vid_bytes)

    warc_path = bag_dir / 'warc' / 'headers.warc.gz'
    if warc_path.exists():
        warc_path.unlink()
    warc = HeaderWarcWriter(warc_path, kem_id)
    try:
        mock_vurl = 'https://vod.kocw.net/sample/intro.mp4'
        warc.write_full_exchange(
            'POST', VOD_URL,
            {'User-Agent': UA, 'Content-Type': 'application/x-www-form-urlencoded'},
            b'l=MOCKLOC&t=m',
            200, 'OK',
            [('Date', 'Tue, 01 Dec 2026 00:00:00 GMT'), ('Content-Type', 'text/plain; charset=utf-8')],
            mock_vurl.encode('utf-8'),
            remote_ip='127.0.0.1',
        )
        warc.write_header_exchange(
            'GET', mock_vurl,
            {'User-Agent': UA, 'Accept-Encoding': 'identity'},
            200, 'OK',
            [
                ('Date', 'Tue, 01 Dec 2026 00:00:01 GMT'),
                ('ETag', '"smoke-etag-1"'),
                ('Last-Modified', 'Mon, 30 Nov 2026 12:00:00 GMT'),
                ('Content-Type', 'video/mp4'),
                ('Content-Length', str(len(vid_bytes))),
            ],
            remote_ip='127.0.0.1',
            payload_sha256=sha256_hex(vid_bytes),
            payload_bytes=len(vid_bytes),
            bagit_rel_path='data/videos/001-1001-intro.mp4',
            duration_sec=120.5,
        )
    finally:
        warc.close()

    finalize_bag(bag_dir, sample_course, 'docs,captions,videos')
    ok, errs, stats = verify_bag(bag_dir)
    if not ok:
        raise SystemExit(f'Smoke test FAILED initial verify: {errs}')

    # Verify tamper detection catches a single modified payload byte.
    vid_path.write_bytes(vid_bytes[:-1] + b'X')
    tamper_ok, tamper_errs, _ = verify_bag(bag_dir)
    vid_path.write_bytes(vid_bytes)
    if tamper_ok or not any('checksum mismatch' in e for e in tamper_errs):
        raise SystemExit(f'Smoke test FAILED tamper check: ok={tamper_ok} errs={tamper_errs}')

    ok2, errs2, _ = verify_bag(bag_dir)
    if not ok2:
        raise SystemExit(f'Smoke test FAILED post-restore verify: {errs2}')

    print(
        f'SMOKE PASS: {bag_dir} ({stats["payload_files"]} payload files, '
        f'{stats["payload_bytes"]} bytes, {stats["tag_files"]} tag files, '
        f'{stats["warc_records"]} WARC records, tamper check OK)'
    )


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description='Sharded KOCW RFC 8493 BagIt + HTTP-header WARC 1.1 mirror tool.'
    )
    p.add_argument('--courses', type=Path, default=Path('phase0/courses.jsonl'),
                   help='Path to Phase 0 courses.jsonl (default: phase0/courses.jsonl)')
    p.add_argument('--out', type=Path, default=Path('bags'),
                   help='Output directory for BagIt bags (default: bags)')
    p.add_argument('--shard', help='1-indexed shard K/N (selects kemId %% N == K - 1, e.g. 1/8)')
    p.add_argument('--kem-range', help='Inclusive kemId range MIN:MAX (open ends allowed, e.g. 100000:500000)')
    p.add_argument('--only', default='all',
                   help='Asset types to mirror: all, docs, captions, thumbs, videos, or comma-separated (default: all)')
    p.add_argument('--license', choices=('all', 'open'), default='all',
                   help='License filter: all or open (CC/KOGL only; default: all)')
    p.add_argument('--order', choices=('kemid', 'views'), default='kemid',
                   help='Course order: kemid ascending (default) or views descending')
    p.add_argument('--max-bytes',
                   help='Stop queuing new downloads once payload in --out reaches SIZE '
                        '(B; K/KiB..P/PiB = 1024^n; KB..PB = 1000^n; e.g. 5.5T, 500G, 100MB)')
    p.add_argument('--workers', type=int, default=2, help='Concurrent course workers (default: 2)')
    p.add_argument('--limit', type=int, help='Maximum number of matched courses to process')
    p.add_argument('--dry-run', action='store_true', help='Print matched courses and planned downloads without fetching')
    p.add_argument('--verify', action='store_true', help='Verify BagIt manifests, Payload-Oxum, and WARC 1.1 headers')
    p.add_argument('--timestamp', choices=('none', 'rfc3161', 'ots', 'both'), default='none',
                   help='Optional RFC 3161 (openssl ts) and/or OpenTimestamps (ots) manifest stamping')
    p.add_argument('--stamp-each-bag', action='store_true',
                   help='Stamp every bag tagmanifest-sha256.txt instead of a single collection manifest')
    p.add_argument('--smoke', action='store_true',
                   help='Run offline BagIt + WARC 1.1 smoke and tamper-detection test in --out')
    return p


def main():
    args = build_parser().parse_args()

    if args.smoke:
        cmd_smoke(args.out)
        return

    if args.verify:
        cmd_verify(args.out, args.timestamp, args.stamp_each_bag)
        return

    if args.workers < 1:
        raise SystemExit('--workers must be >= 1')

    shard = parse_shard(args.shard) if args.shard else None
    kem_range = parse_kem_range(args.kem_range) if args.kem_range else None
    only = parse_only(args.only)
    max_bytes = parse_byte_size(args.max_bytes) if args.max_bytes else None

    courses = load_courses(args.courses, args.license, shard, kem_range, args.limit, order=args.order)
    totals = Counter()
    active_courses = 0
    for c in courses:
        plan = plan_course_assets(c, only)
        if only == {'docs', 'captions', 'thumbs', 'videos'} or any(plan.values()):
            active_courses += 1
        for k, v in plan.items():
            totals[k] += len(v)

    existing_bytes = existing_payload_bytes(args.out) if max_bytes is not None else 0
    budget_note = ''
    if max_bytes is not None:
        budget_note = f', max_bytes={format_size(max_bytes)} ({max_bytes} B, existing={format_size(existing_bytes)})'

    print(
        f'Matched {len(courses)} courses ({active_courses} active for --only {args.only}, '
        f'order={args.order}{budget_note}): '
        f'docs={totals["docs"]}, captions={totals["captions"]}, '
        f'thumbs={totals["thumbs"]}, videos={totals["videos"]}',
        flush=True,
    )

    if args.dry_run:
        for c in courses[:10]:
            plan = plan_course_assets(c, only)
            print(
                f'  kemId={c["kemId"]} views={course_views(c)} lic={c.get("license_type", "NONE")} '
                f'docs={len(plan["docs"])} caps={len(plan["captions"])} '
                f'vids={len(plan["videos"])} title={c.get("title", "")!r}'
            )
        if len(courses) > 10:
            print(f'  ... ({len(courses) - 10} more courses)')
        return

    args.out.mkdir(parents=True, exist_ok=True)
    budget = ByteBudget(max_bytes, initial_bytes=existing_bytes) if max_bytes is not None else None
    err_lock = threading.Lock()
    done_courses = 0
    dl_files = 0
    skip_files = 0
    err_files = 0
    processed = 0
    budget_stopped = False
    t0 = time.time()

    course_iter = iter(courses)
    in_flight = set()

    def submit_next(pool):
        nonlocal budget_stopped
        while len(in_flight) < args.workers:
            if budget is not None and budget.exceeded():
                budget_stopped = True
                break
            try:
                c = next(course_iter)
            except StopIteration:
                break
            in_flight.add(
                pool.submit(mirror_course, c, args.out, only, args.timestamp, args.stamp_each_bag, err_lock, budget)
            )

    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        submit_next(pool)
        while in_flight:
            done_futs, in_flight = wait(in_flight, return_when=FIRST_COMPLETED)
            for fut in done_futs:
                res = fut.result()
                processed += 1
                if not res['skipped_empty']:
                    done_courses += 1
                if res.get('budget_stopped'):
                    budget_stopped = True
                dl_files += res['downloaded']
                skip_files += res['skipped']
                err_files += res['errors']
                if processed % 25 == 0 or (not in_flight and budget_stopped):
                    elapsed = time.time() - t0
                    b_note = ''
                    if budget is not None:
                        used, lim = budget.snapshot()
                        b_note = f', budget={format_size(used)}/{format_size(lim)}'
                    print(
                        f'[{utc_now()}] {processed}/{len(courses)} courses '
                        f'(bags={done_courses}, +{dl_files} files, {skip_files} skipped, '
                        f'{err_files} err{b_note}, {elapsed:.0f}s)',
                        flush=True,
                    )
            submit_next(pool)

    tmp_root = args.out / '.tmp'
    if tmp_root.is_dir():
        try:
            tmp_root.rmdir()
        except OSError:
            pass

    if done_courses > 0:
        cm = write_collection_manifest(args.out)
        if args.timestamp != 'none' and not args.stamp_each_bag:
            stamp_file(cm, args.timestamp)

    b_final = ''
    if budget is not None:
        used, lim = budget.snapshot()
        state = 'budget reached' if budget.exceeded() else 'within budget'
        b_final = f', payload={format_size(used)}/{format_size(lim)} ({state})'

    print(
        f'MIRROR COMPLETE: {done_courses} bags, {dl_files} downloaded, {skip_files} skipped, '
        f'{err_files} errors{b_final}',
        flush=True,
    )


if __name__ == '__main__':
    main()
