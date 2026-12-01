#!/usr/bin/env python3
"""Bulk upload lecture videos to YouTube with playlists, attribution, and flock-safe resume.

Environment variables:
  YOUTUBE_CLIENT_SECRET  Path to Google OAuth desktop client secrets JSON (default: client_secret.json)
  YOUTUBE_TOKEN_FILE     Path to cached OAuth token JSON (default: token.json)
  KOCW_LECTURES_DIR      Base directory for local lecture folders (default: lectures)
  KOCW_PROGRESS_FILE     Shared progress JSON file (default: progress.json)
  KOCW_UPLOAD_LOG        Upload log path (default: upload.log)
"""

import argparse
import fcntl
import json
import os
import socket
import sys
import time
from pathlib import Path

from google.auth.exceptions import RefreshError
from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import InstalledAppFlow
from googleapiclient.discovery import build
from googleapiclient.errors import HttpError
from googleapiclient.http import MediaFileUpload

SCOPES = [
    'https://www.googleapis.com/auth/youtube.upload',
    'https://www.googleapis.com/auth/youtube',
]

CLIENT_SECRET = Path(os.environ.get('YOUTUBE_CLIENT_SECRET', 'client_secret.json'))
TOKEN_FILE = Path(os.environ.get('YOUTUBE_TOKEN_FILE', 'token.json'))
LECTURES_DIR = Path(os.environ.get('KOCW_LECTURES_DIR', 'lectures'))
PROGRESS_FILE = Path(os.environ.get('KOCW_PROGRESS_FILE', 'progress.json'))
LOG_FILE = Path(os.environ.get('KOCW_UPLOAD_LOG', 'upload.log'))


def log(msg: str):
    line = f'[{time.strftime("%Y-%m-%d %H:%M:%S")}] {msg}'
    print(line, flush=True)
    with open(LOG_FILE, 'a', encoding='utf-8') as f:
        f.write(line + '\n')


def load_progress() -> dict:
    if PROGRESS_FILE.exists():
        return json.loads(PROGRESS_FILE.read_text(encoding='utf-8'))
    return {'uploaded': {}, 'playlists': {}}


def save_progress(progress: dict):
    """Merge into the on-disk file under flock so concurrent runs keep each other's entries."""
    with open(PROGRESS_FILE, 'a+', encoding='utf-8') as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        f.seek(0)
        disk = json.loads(f.read() or '{}')
        for k, v in disk.items():
            if isinstance(v, dict):
                progress.setdefault(k, {}).update({x: y for x, y in v.items() if x not in progress[k]})
        f.seek(0)
        f.truncate()
        f.write(json.dumps(progress, indent=2, ensure_ascii=False))


def get_youtube_service():
    creds = None
    if TOKEN_FILE.exists():
        creds = Credentials.from_authorized_user_file(str(TOKEN_FILE), SCOPES)
    if creds and not creds.valid and creds.refresh_token:
        try:
            creds.refresh(Request())
        except RefreshError:
            creds = None
    if not creds or not creds.valid:
        if not CLIENT_SECRET.is_file():
            raise FileNotFoundError(
                f'Google OAuth client secret not found: {CLIENT_SECRET} '
                '(set YOUTUBE_CLIENT_SECRET or place client_secret.json in cwd)'
            )
        flow = InstalledAppFlow.from_client_secrets_file(str(CLIENT_SECRET), SCOPES)
        # Clear any global socket timeout while waiting for the browser OAuth callback.
        prev_timeout = socket.getdefaulttimeout()
        socket.setdefaulttimeout(None)
        try:
            creds = flow.run_local_server(port=0)
        finally:
            socket.setdefaulttimeout(prev_timeout)
    TOKEN_FILE.write_text(creds.to_json(), encoding='utf-8')
    return build('youtube', 'v3', credentials=creds)


def find_existing_playlist(youtube, title: str):
    """Return existing playlist ID matching title on the authenticated channel, or None."""
    page_token = None
    while True:
        req = youtube.playlists().list(part='snippet', mine=True, maxResults=50, pageToken=page_token)
        resp = req.execute()
        for item in resp.get('items', []):
            if item['snippet']['title'] == title:
                return item['id']
        page_token = resp.get('nextPageToken')
        if not page_token:
            return None


def get_or_create_playlist(youtube, title: str, description: str, progress: dict) -> str:
    """Reuse an existing playlist or create a new public playlist."""
    playlists = progress.setdefault('playlists', {})
    if title in playlists:
        playlist_id = playlists[title]
        log(f'Reusing playlist from progress: {title} ({playlist_id})')
        return playlist_id

    existing = find_existing_playlist(youtube, title)
    if existing:
        log(f'Found existing playlist: {title} ({existing})')
        playlists[title] = existing
        save_progress(progress)
        return existing

    resp = youtube.playlists().insert(
        part='snippet,status',
        body={
            'snippet': {'title': title, 'description': description},
            'status': {'privacyStatus': 'public'},
        },
    ).execute()
    playlist_id = resp['id']
    log(f'Created playlist: {title} ({playlist_id})')
    playlists[title] = playlist_id
    save_progress(progress)
    return playlist_id


def upload_video(youtube, filepath: Path, title: str, description: str, playlist_id: str, tags: list) -> str:
    """Upload a single video with resumable chunks and attach it to playlist_id."""
    body = {
        'snippet': {
            'title': title,
            'description': description,
            'tags': tags,
            'defaultLanguage': 'ko',
        },
        'status': {
            'privacyStatus': 'public',
            'selfDeclaredMadeForKids': False,
            'license': 'youtube',
        },
    }

    filesize_mb = filepath.stat().st_size / 1024 / 1024
    media = MediaFileUpload(str(filepath), chunksize=50 * 1024 * 1024, resumable=True)
    request = youtube.videos().insert(part='snippet,status', body=body, media_body=media)

    log(f'  Uploading: {title} ({filesize_mb:.0f}MB)')
    start_time = time.time()
    response = None
    while response is None:
        status, response = request.next_chunk()
        if status:
            pct = int(status.progress() * 100)
            elapsed = time.time() - start_time
            if status.progress() > 0:
                eta = elapsed / status.progress() * (1 - status.progress())
                log(f'    {pct}% ({elapsed:.0f}s elapsed, ~{eta:.0f}s remaining)')
            else:
                log(f'    {pct}%')

    video_id = response['id']
    elapsed = time.time() - start_time
    speed = filesize_mb / elapsed if elapsed > 0 else 0
    log(f'  Done: https://youtu.be/{video_id} ({elapsed:.0f}s, {speed:.1f}MB/s)')

    youtube.playlistItems().insert(
        part='snippet',
        body={
            'snippet': {
                'playlistId': playlist_id,
                'resourceId': {'kind': 'youtube#video', 'videoId': video_id},
            },
        },
    ).execute()
    log('  Added to playlist')
    return video_id


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description='Upload local lecture MP4 directories to YouTube from a JSON manifest.')
    p.add_argument(
        'courses_json', type=Path,
        help='JSON list of courses (keys: dir, subject, prof, univ, year, playlist_title, playlist_desc, kocw_url, attribution, tags)',
    )
    return p


def main():
    args = build_parser().parse_args()
    courses = json.loads(args.courses_json.read_text(encoding='utf-8'))

    youtube = get_youtube_service()
    progress = load_progress()
    uploaded = progress.setdefault('uploaded', {})

    local = [f'{c["dir"]}/{p.name}' for c in courses for p in (LECTURES_DIR / c['dir']).glob('*.mp4')]
    total_videos = len(local)
    done_count = sum(k in uploaded for k in local)
    log(f'Progress: {done_count}/{total_videos} uploaded')

    for course in courses:
        course_dir = LECTURES_DIR / course['dir']
        if not course_dir.exists():
            log(f'Directory not found: {course_dir}')
            continue

        videos = sorted(course_dir.glob('*.mp4'))
        if not videos:
            log(f'No videos in {course_dir}')
            continue

        log('')
        log(f'=== {course["playlist_title"]} ({len(videos)} videos) ===')
        playlist_id = get_or_create_playlist(
            youtube, course['playlist_title'], course.get('playlist_desc', ''), progress,
        )

        for video_path in videos:
            title = f'[{course["subject"]}] {video_path.stem} - {course["prof"]} ({course["univ"]}, {course["year"]})'
            if len(title) > 100:
                title = title[:99] + '~'
            file_key = f'{course["dir"]}/{video_path.name}'

            if file_key in uploaded:
                yt_id = uploaded[file_key]
                log(f'  Skipping (already uploaded): {title} -> https://youtu.be/{yt_id}')
                continue

            num = video_path.stem[:2]
            src_url = course.get('video_urls', {}).get(num, '')
            desc_lines = [course['playlist_title'], title, '']
            if course.get('kocw_url'):
                desc_lines.append(f'KOCW: {course["kocw_url"]}')
            if src_url:
                desc_lines.append(f'Source: {src_url}')
            if course.get('attribution'):
                desc_lines += ['', course['attribution']]
            description = '\n'.join(desc_lines)

            max_retries = 3
            for attempt in range(max_retries):
                try:
                    video_id = upload_video(
                        youtube, video_path, title, description, playlist_id, course.get('tags', []),
                    )
                    uploaded[file_key] = video_id
                    save_progress(progress)
                    done_count += 1
                    log(f'  Progress: {done_count}/{total_videos} ({total_videos - done_count} remaining)')
                    break
                except HttpError as e:
                    reason = ''
                    if e.resp and e.error_details:
                        reason = e.error_details[0].get('reason', '')
                    if reason in ('uploadLimitExceeded', 'quotaExceeded') or 'quota' in str(e).lower() or 'upload limit' in str(e).lower():
                        log(f'  QUOTA/UPLOAD LIMIT REACHED. {done_count}/{total_videos} uploaded so far.')
                        save_progress(progress)
                        sys.exit(0)
                    if attempt < max_retries - 1:
                        wait = 30 * (attempt + 1)
                        log(f'  ERROR: {e}')
                        log(f'  Retrying in {wait}s (attempt {attempt + 2}/{max_retries})...')
                        time.sleep(wait)
                    else:
                        log(f'  FAILED after {max_retries} attempts: {e}')
                        break
                except Exception as e:
                    if attempt < max_retries - 1:
                        wait = 30 * (attempt + 1)
                        log(f'  ERROR: {e}')
                        log(f'  Retrying in {wait}s (attempt {attempt + 2}/{max_retries})...')
                        time.sleep(wait)
                    else:
                        log(f'  FAILED after {max_retries} attempts: {e}')
                        break

            time.sleep(3)

    log('')
    log(f'ALL DONE! {done_count}/{total_videos} videos uploaded.')


if __name__ == '__main__':
    main()
