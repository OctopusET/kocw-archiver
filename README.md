# kocw-archiver

Archival toolkit for Korea Open CourseWare (KOCW, `www.kocw.net`), scheduled for permanent shutdown on 2026-12-30 24:00 KST.

Components:
- `kocw_phase0.py`: Phase 0 full course discovery and ISO 28500 WARC 1.1 metadata crawler with SHA-256 manifest and RFC 3161 TSA timestamping.
- `kocw_bagit.py`: Phase 1/2 sharded mirror that reads `phase0/courses.jsonl` and downloads KOCW-hosted docs, captions, thumbnails, and MP4 videos into per-course RFC 8493 BagIt packages with header-only WARC 1.1 provenance records.
- `kocw_scan.py`, `kocw_archive.py`, `upload.py`: Optional catalog resolver and YouTube / Internet Archive upload tools.

## Requirements

- Python 3.11+
- `uv` (recommended) or `pip`
- System tools:
  - `ffprobe` (MP4 duration verification)
  - `openssl` (optional RFC 3161 TSA timestamping)
  - `ots` (optional OpenTimestamps client)
  - `curl` (required only for `kocw_archive.py`)

## Setup

```sh
uv venv
uv pip install -e .
```

Or run scripts directly with the virtualenv Python (`.venv/bin/python`).

## Phase 0: Discovery and WARC 1.1 Metadata Crawl

1. Smoke test (5 sample courses + WARC 1.1 self-validation):
```sh
.venv/bin/python kocw_phase0.py smoke
```

2. Discover all `kemId`s across `majorCourses/lev.do`, `univCoursesAll.do`, `orgCoursesAll.do`, and `kocwStatisticsExcel.do`:
```sh
.venv/bin/python kocw_phase0.py discover
```

3. Crawl all `kemView.do` pages into `phase0/warc/*.warc.gz` and `phase0/courses.jsonl` (resumable):
```sh
.venv/bin/python kocw_phase0.py crawl --workers 8
```

4. Generate `phase0/summary.json`, `phase0/manifest-sha256.txt`, and RFC 3161 timestamp (`manifest-sha256.txt.tsr`):
```sh
.venv/bin/python kocw_phase0.py summarize --probe 100
```

5. Upload the Phase 0 WARC files, metadata, manifest, and RFC 3161 timestamp to Internet Archive (requires `IA_ACCESS` and `IA_SECRET`; add `--dry-run` to preview):
```sh
IA_ACCESS=... IA_SECRET=... .venv/bin/python kocw_phase0.py upload-ia --identifier kocw-2026-phase0-metadata
```

Pass `--out DIR` to any subcommand to change the output directory (default: `phase0`).

## Phase 1/2: Sharded BagIt Mirror

`kocw_bagit.py` reads `phase0/courses.jsonl` and mirrors KOCW-hosted assets (`kocw.net`, `kocw.or.kr`, `kinxcdn.com`) without following external university LMS links.

### Sharding Across Machines

`--shard K/N` (1-indexed, `1 <= K <= N`) deterministically selects courses where `kemId % N == K - 1`, guaranteeing zero overlap across operators regardless of `courses.jsonl` line order.

```sh
# Dry-run plan for shard 1 of 8 (docs and captions only)
.venv/bin/python kocw_bagit.py --courses phase0/courses.jsonl --shard 1/8 --only docs,captions --dry-run

# Phase 1: mirror docs and captions (fast, small footprint)
.venv/bin/python kocw_bagit.py --courses phase0/courses.jsonl --shard 1/8 --only docs,captions --out bags --workers 4

# Phase 2: mirror MP4 videos for open-licensed courses in a kemId range
.venv/bin/python kocw_bagit.py --courses phase0/courses.jsonl --shard 1/8 --kem-range 1000000:1500000 --only videos --license open --out bags --workers 2

# Priority + storage-budget mode (top-viewed courses up to 5.5 TiB)
.venv/bin/python kocw_bagit.py --courses phase0/courses.jsonl --only videos --order views --max-bytes 5.5T --out bags --workers 2
```

Flags:
- `--courses FILE`: Input JSONL from Phase 0 (default: `phase0/courses.jsonl`).
- `--out DIR`: Output directory for per-course bags (default: `bags`).
- `--shard K/N`: 1-indexed deterministic shard (`kemId % N == K - 1`).
- `--kem-range MIN:MAX`: Inclusive `kemId` filter (open-ended `MIN:` or `:MAX` supported).
- `--only LIST`: Subset of `all`, `docs`, `captions`, `thumbs`, `videos` (comma-separated).
- `--license all|open`: Mirror all courses or only CC/KOGL-licensed courses.
- `--order kemid|views`: Process courses by `kemId` ascending (default) or view count descending.
- `--max-bytes SIZE`: Stop queuing new downloads once existing + newly downloaded payload in `--out` reaches `SIZE`; in-flight downloads finish and finalize valid BagIt manifests. Units: `B` (bytes), `K`/`KiB`..`P`/`PiB` (binary `1024^n`), `KB`..`PB` (decimal `1000^n`).
- `--workers W`: Concurrent course workers (default: `2`).
- `--limit N`: Cap matched courses processed.
- `--dry-run`: Print matched counts, order, budget, and sample courses without downloading.

### BagIt Layout and Provenance

Each course is stored at `<out>/kocw-<kemId>/` following IETF RFC 8493:

```text
kocw-<kemId>/
  bagit.txt
  bag-info.txt
  manifest-sha256.txt
  tagmanifest-sha256.txt
  warc/
    headers.warc.gz
  data/
    course.json
    docs/
    captions/
    thumbnail/
    videos/
```

- Downloads resume via HTTP `Range` into `<out>/.tmp/<kemId>/`, check exact `Content-Length` (and `ffprobe` duration for MP4s), and move atomically into `data/`.
- `warc/headers.warc.gz` records the full `POST /home/vod.do` exchange plus header-only `WARC-Truncated: length` HTTP responses (`Date`, `ETag`, `Last-Modified`, `Content-Length`, `WARC-IP-Address`, `WARC-Payload-Digest`) and companion `metadata` records linking `data/` paths without duplicating MP4 bytes.

### Verification and Timestamping

```sh
# Offline smoke test (BagIt + header WARC 1.1 + tamper check)
.venv/bin/python kocw_bagit.py --smoke --out /path/to/smoke_dir

# Verify BagIt manifests, Payload-Oxum, and WARC 1.1 headers
.venv/bin/python kocw_bagit.py --verify --out bags

# Verify and stamp collection-manifest-sha256.txt with RFC 3161 and/or OpenTimestamps
.venv/bin/python kocw_bagit.py --verify --out bags --timestamp rfc3161
.venv/bin/python kocw_bagit.py --verify --out bags --timestamp both --stamp-each-bag
```

## Optional: YouTube and Internet Archive Upload

Credentials are read from environment variables and never stored in this repository:
- `YOUTUBE_CLIENT_SECRET`: Path to Google OAuth desktop client secret JSON (default: `client_secret.json`).
- `YOUTUBE_TOKEN_FILE`: Path to cached OAuth token JSON (default: `token.json`).
- `IA_ACCESS` and `IA_SECRET`: Internet Archive S3 API keys.

```sh
# Resolve top N courses from a KOCW catalog CSV export
.venv/bin/python kocw_scan.py kocw_catalog.csv 100 > kocw_candidates.json

# Archive selected courses (materials to archive.org, videos to YouTube)
IA_ACCESS=... IA_SECRET=... YOUTUBE_CLIENT_SECRET=/path/to/client_secret.json \
  .venv/bin/python kocw_archive.py kocw_selected.json

# Upload materials only
IA_ACCESS=... IA_SECRET=... .venv/bin/python kocw_archive.py kocw_selected.json --docs-only

# Upload local MP4 directories from a JSON manifest
YOUTUBE_CLIENT_SECRET=/path/to/client_secret.json .venv/bin/python upload.py courses.json
```

## License

MIT. See [LICENSE](LICENSE).
