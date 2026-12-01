#!/usr/bin/env python3
"""Resolve top KOCW catalog courses to kemIds and scrape license, lectures, and materials.

Usage: kocw_scan.py catalog.csv N > candidates.json
catalog.csv: kocwStatistics.do?statType=5 Excel export converted to CSV.
"""

import argparse
import csv
import html
import json
import os
import re
import sys
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

CACHE = Path(os.environ.get('KOCW_CACHE_DIR', 'kocw_cache'))
UA = {'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) kocw-archiver/1.0'}


def fetch(url: str, data=None) -> str:
    CACHE.mkdir(parents=True, exist_ok=True)
    key = re.sub(r'[^\w]+', '_', url + (urllib.parse.urlencode(data) if data else ''))[-200:]
    f = CACHE / key
    if f.exists():
        return f.read_text(encoding='utf-8')
    body = urllib.parse.urlencode(data).encode('utf-8') if data else None
    text = ''
    for attempt in range(3):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, body, UA), timeout=60) as r:
                text = r.read().decode('utf-8', 'replace')
            break
        except OSError:
            if attempt == 2:
                raise
            time.sleep(5)
    f.write_text(text, encoding='utf-8')
    time.sleep(0.5)
    return text


def norm(s: str) -> str:
    return re.sub(r'\s+', '', s)


def text(s: str) -> str:
    return ' '.join(html.unescape(re.sub(r'<[^>]+>', ' ', s)).split())


def search(title: str, prof: str, univ: str):
    """Yield kemIds whose search listing matches title, univ, and professor."""
    prof = prof.split(',')[0].strip()
    short = re.sub(r'\(.*?\)|[^\w\s]', ' ', title).strip()
    for q in (f'{title} {prof}', f'{short} {prof}', prof):
        page = fetch('https://www.kocw.net/home/search/search.do', {'query': q})
        for item in page.split('class="listWrap2"')[1:]:
            kem = re.search(r'f_getLectures2\(this,(\d+)', item)
            names = {norm(text(n)) for n in re.findall(r'<a href="/home/cview.do[^"]*">(.*?)</a>', item, re.S)}
            if kem and norm(title) in names and univ.removeprefix('국립') in item and prof in item:
                yield int(kem.group(1))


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


def course(kem_id: int) -> dict:
    page = fetch(f'https://www.kocw.net/home/search/kemView.do?kemId={kem_id}')
    i = page.find('<h3 class="detailTitle"')
    block = text(page[i:i + 8000]) if i >= 0 else ''

    def field(name: str) -> str:
        m = re.search(name + r' (.+?) (?:주제분류|강의학기|조회수|평점|$)', block)
        return m.group(1).strip() if m else ''

    lectures = {}
    for m in re.finditer(r"f_play\('([^']*)','(\d+)','(\d+)',(\d+),'((?:[^'\\]|\\.)*)'\s*,'(\d+)'", page):
        loc, _, lid, _, title, num = m.groups()
        lectures.setdefault(int(num), {
            'num': int(num),
            'lectureId': int(lid),
            'title': html.unescape(title.replace("\\'", "'")).strip(),
            'loc': loc,
        })
    docs = {}
    for m in re.finditer(r"f_vewLec\('([^']*)','\d+','(\d+)',\d+,(\d+)", page):
        url, lid, _ = m.groups()
        docs.setdefault(url, int(lid))
    ext = sorted(set(re.findall(r"f_vewLec\('(https?://(?!contents\d?\.kocw)[^']*)'", page)))
    desc = re.search(r'평점 \S+ \(\d+\) (.*)', block)
    title_m = re.search(r'og:title"\s+content="([^"]*)"', page)
    return {
        'kemId': kem_id,
        'title': html.unescape(title_m.group(1)).strip() if title_m else '',
        'subject': field('주제분류'),
        'term': field('강의학기'),
        'views': field('조회수'),
        'rating': field('평점'),
        'description': desc.group(1)[:600] if desc else '',
        'license': license_of(page),
        'lectures': [lectures[k] for k in sorted(lectures)],
        'docs': [{'url': u, 'lectureId': lid} for u, lid in docs.items()],
        'external': ext[:5],
        'univ_prof': block[:200],
    }


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description='Resolve top KOCW catalog rows to kemIds and scrape course metadata.')
    p.add_argument('catalog_csv', type=Path, help='CSV exported from kocwStatistics.do?statType=5')
    p.add_argument('limit', type=int, help='Number of top courses (by views) to resolve')
    p.add_argument('--cache', type=Path, default=CACHE, help='HTML cache directory (default: kocw_cache)')
    p.add_argument('--workers', type=int, default=4, help='Concurrent worker threads (default: 4)')
    return p


def main():
    global CACHE
    args = build_parser().parse_args()
    CACHE = args.cache
    CACHE.mkdir(parents=True, exist_ok=True)

    with open(args.catalog_csv, encoding='utf-8') as f:
        rows = [r for r in csv.reader(f) if len(r) == 11][1:]
    for r in rows:
        r[10] = int(r[10].replace(',', '') or 0)
    rows.sort(key=lambda r: -r[10])

    def resolve(r):
        _, title, term, univ, prof, *_, views = r
        item = {'catalog': {'title': title, 'term': term, 'univ': univ, 'prof': prof, 'views': views}}
        try:
            for kem_id in dict.fromkeys(search(title, prof, univ)):
                c = course(kem_id)
                if norm(c['term']) == norm(term):
                    item['course'] = c
                    break
        except Exception as e:
            item['error'] = str(e)
        print(
            title, univ, prof,
            item.get('course', {}).get('kemId'),
            item.get('course', {}).get('license'),
            file=sys.stderr, flush=True,
        )
        return item

    with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        out = list(pool.map(resolve, rows[:args.limit]))
    json.dump(out, sys.stdout, ensure_ascii=False, indent=1)


if __name__ == '__main__':
    main()
