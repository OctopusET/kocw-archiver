#!/usr/bin/env python3
"""Download selected KOCW courses, upload videos to YouTube, and materials to archive.org.

Usage: kocw_archive.py kocw_selected.json [--docs-only]
Each entry: {"kemId": int, "name": str, "prof": str, "univ": str, "year": str}.
Videos are deleted locally once uploaded. Progress is shared with upload.py (progress.json).
On YouTube quota exhaustion, sleeps until the Pacific-midnight reset and continues.
IA upload requires IA_ACCESS and IA_SECRET in the environment; otherwise it is deferred.
"""

import argparse
import datetime
import json
import os
import re
import socket
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from zoneinfo import ZoneInfo

from googleapiclient.errors import HttpError

import kocw_scan
from upload import (
    LECTURES_DIR,
    get_or_create_playlist,
    get_youtube_service,
    load_progress,
    log,
    save_progress,
    upload_video,
)

UA = 'Mozilla/5.0 (X11; Linux x86_64) kocw-archiver/1.0'
KOCW_DOC_HOST_RE = re.compile(r'(?:^|\.)(?:kocw\.net|kocw\.or\.kr|kinxcdn\.com)$', re.I)


def license_name(url) -> str:
    if not url:
        return 'Unspecified'
    m = re.search(r'licenses/([a-z-]+)/([\d.]+)/(\w+)', url)
    if m:
        return f'CC {m.group(1).upper()} {m.group(2)} {m.group(3).upper()}'
    if 'kogl' in url.lower():
        return 'KOGL'
    return url


def safe(s: str) -> str:
    return re.sub(r'[/\\:*?"<>|]', '-', s).strip()


def is_kocw_doc(url: str) -> bool:
    host = urllib.parse.urlsplit(url).hostname or ''
    return bool(KOCW_DOC_HOST_RE.search(host))


def wait_for_quota_reset(e):
    """API quota resets at Pacific midnight; channel upload limits use a rolling window."""
    log(f'Limit hit: {str(e)[-300:]}')
    if 'uploadLimitExceeded' in str(e):
        until = datetime.datetime.now().astimezone() + datetime.timedelta(hours=1)
    else:
        now = datetime.datetime.now(ZoneInfo('America/Los_Angeles'))
        until = (now + datetime.timedelta(days=1)).replace(hour=0, minute=10, second=0, microsecond=0)
    log(f'Sleeping until {until.astimezone().strftime("%Y-%m-%d %H:%M")}')
    # Short wall-clock sleeps: time.sleep() pauses during system suspend.
    while datetime.datetime.now().astimezone() < until:
        time.sleep(300)


def download_video(loc: str, path: Path):
    url = subprocess.run(
        [
            'curl', '-s', '-A', UA, '-X', 'POST', 'https://www.kocw.net/home/vod.do',
            '--data-urlencode', f'l={loc}', '--data-urlencode', 't=m',
        ],
        capture_output=True, text=True, check=True,
    ).stdout.strip()
    if not url.startswith(('http://', 'https://')):
        raise RuntimeError(f'unexpected vod.do response: {url[:80]!r}')
    subprocess.run(['curl', '-s', '-f', '-A', UA, '-C', '-', '--retry', '5', '-o', str(path), url], check=True)
    dur = subprocess.run(
        ['ffprobe', '-v', 'error', '-show_entries', 'format=duration', '-of', 'csv=p=0', str(path)],
        capture_output=True, text=True,
    ).stdout.strip()
    if not dur or float(dur) < 1:
        raise RuntimeError(f'bad video ({dur!r}): {path}')


def ia_upload(identifier: str, files: list[Path], meta: dict) -> bool:
    access, secret = os.environ.get('IA_ACCESS'), os.environ.get('IA_SECRET')
    if not access or not secret:
        return False
    for i, f in enumerate(files):
        headers = {'authorization': f'LOW {access}:{secret}', 'x-archive-queue-derive': '0'}
        if i == 0:
            headers['x-archive-auto-make-bucket'] = '1'
            for k, v in meta.items():
                for j, val in enumerate(v if isinstance(v, list) else [v]):
                    headers[f'x-archive-meta{j:02d}-{k}'] = 'uri(' + urllib.parse.quote(str(val)) + ')'
        url = f'https://s3.us.archive.org/{identifier}/{urllib.parse.quote(f.name)}'
        for attempt in range(1, 11):
            try:
                req = urllib.request.Request(url, f.read_bytes(), headers, method='PUT')
                urllib.request.urlopen(req, timeout=600).read()
                break
            except urllib.error.HTTPError as e:
                if e.code != 503 or attempt == 10:
                    raise
                log(f'  IA 503 Slow Down, retry {attempt} in {60 * attempt}s')
                time.sleep(60 * attempt)
        log(f'  IA: {f.name}')
    return True


def archive_docs(sel: dict, c: dict, attribution: str, progress: dict):
    kem = str(sel['kemId'])
    docs = [d for d in c['docs'] if is_kocw_doc(d['url'])]
    ia = progress.setdefault('ia', {})
    if not docs or kem in ia:
        return ia.get(kem)
    ddir = LECTURES_DIR / 'docs' / kem
    ddir.mkdir(parents=True, exist_ok=True)
    files = []
    for i, d in enumerate(docs, 1):
        name = f'{i:02d}-{safe(urllib.parse.unquote(d["url"].rsplit("/", 1)[-1]))}'
        path = ddir / name
        if not path.exists():
            subprocess.run(['curl', '-s', '-f', '-A', UA, '--retry', '5', '-o', str(path), d['url']], check=True)
        files.append(path)
    identifier = f'kocw-{kem}'
    lic = c.get('license') or ''
    meta = {
        'mediatype': 'texts',
        'collection': 'opensource',
        'title': f'{sel["name"]} ({sel["year"]}) - {sel["prof"]}, {sel["univ"]} [KOCW lecture materials]',
        'creator': sel['prof'],
        'date': str(sel['year'])[:4],
        'language': 'kor',
        'subject': ['KOCW', sel['name'], sel['univ']],
        'source': f'https://www.kocw.net/home/search/kemView.do?kemId={kem}',
        'description': attribution.replace('\n', '<br>'),
    }
    if lic.startswith(('http://', 'https://')):
        meta['licenseurl'] = lic
    elif 'kogl' in lic.lower():
        meta['licenseurl'] = 'https://www.kogl.or.kr/'
    if not ia_upload(identifier, files, meta):
        log('  IA_ACCESS/IA_SECRET unset, materials deferred')
        return None
    progress['ia'][kem] = identifier
    save_progress(progress)
    return identifier


def archive_course(youtube, sel: dict, progress: dict, docs_only: bool = False):
    c = kocw_scan.course(sel['kemId'])
    kem = sel['kemId']
    kocw_url = f'https://www.kocw.net/home/search/kemView.do?kemId={kem}'
    lic_raw = c.get('license') or ''
    lic_label = license_name(lic_raw)
    playlist_title = f'[{sel["name"]}] {sel["prof"]} ({sel["univ"]}, {sel["year"]})'
    attribution = (
        f'Author: {sel["prof"]} ({sel["univ"]})\n'
        f'Source: KOCW - Korea Open CourseWare (https://www.kocw.net)\n'
        f'License: {lic_label}'
        + (f'\n{lic_raw}' if lic_raw.startswith(('http://', 'https://')) else '')
    )
    log('')
    log(f'=== {playlist_title} kemId={kem} ({len(c["lectures"])} videos, {len(c["docs"])} docs) ===')

    identifier = archive_docs(sel, c, attribution, progress)
    ia_line = f'Materials: https://archive.org/details/{identifier}\n' if identifier else ''

    if docs_only or not c['lectures']:
        return
    playlist_id = get_or_create_playlist(
        youtube,
        playlist_title,
        f'{sel["name"]} - {sel["prof"]} ({sel["univ"]}, {sel["year"]})\nKOCW: {kocw_url}\n{ia_line}\n{attribution}',
        progress,
    )
    tags = [sel['name'], sel['prof'], sel['univ'], 'KOCW']
    cdir = LECTURES_DIR / safe(f'{kem}-{sel["name"]}-{sel["prof"]}')
    cdir.mkdir(parents=True, exist_ok=True)
    width = max(2, len(str(len(c['lectures']))))
    uploaded = progress.setdefault('uploaded', {})

    for lec in c['lectures']:
        stem = f'{lec["num"]:0{width}d}. {safe(lec["title"])}'
        key = f'{cdir.name}/{stem}.mp4'
        if key in uploaded:
            continue
        path = cdir / f'{stem}.mp4'
        title = f'[{sel["name"]}] {stem} - {sel["prof"]} ({sel["univ"]}, {sel["year"]})'
        if len(title) > 100:
            title = title[:99] + '~'
        description = f'{playlist_title}\n{stem}\n\nKOCW: {kocw_url}\n{ia_line}\n{attribution}'

        try:
            download_video(lec['loc'], path)
        except Exception as e:
            log(f'  DOWNLOAD FAILED: {stem}: {e}')
            progress.setdefault('failed', {})[key] = str(e)
            save_progress(progress)
            continue

        errors = 0
        while errors < 3:
            try:
                uploaded[key] = upload_video(youtube, path, title, description, playlist_id, tags)
                save_progress(progress)
                path.unlink()
                break
            except HttpError as e:
                if 'quota' in str(e).lower() or 'uploadLimitExceeded' in str(e):
                    wait_for_quota_reset(e)
                    youtube = get_youtube_service()
                    continue
                errors += 1
                log(f'  ERROR: {e}')
                time.sleep(30 * errors)
            except Exception as e:
                errors += 1
                log(f'  ERROR: {e}')
                time.sleep(30 * errors)
        time.sleep(3)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description='Archive selected KOCW courses to YouTube and Internet Archive.')
    p.add_argument('selected_json', type=Path, help='JSON list of courses ({kemId, name, prof, univ, year})')
    p.add_argument('--docs-only', action='store_true', help='Only archive course materials to Internet Archive')
    return p


def main():
    args = build_parser().parse_args()
    socket.setdefaulttimeout(300)
    selected = json.loads(args.selected_json.read_text(encoding='utf-8'))
    kocw_scan.CACHE.mkdir(parents=True, exist_ok=True)
    youtube = None if args.docs_only else get_youtube_service()
    progress = load_progress()
    for sel in selected:
        archive_course(youtube, sel, progress, args.docs_only)
    log('ALL SELECTED COURSES DONE')


if __name__ == '__main__':
    main()
