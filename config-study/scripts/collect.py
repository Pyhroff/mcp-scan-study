"""Collect and deduplicate public MCP config files via GitHub code search.

Security/privacy rules:
- Raw files are stored ONLY in mcp-study/raw/ (gitignored).
- Never print file contents or credentials.
- out/index.csv stores metadata only (no file contents).
"""
from __future__ import annotations

import concurrent.futures
import csv
import datetime as dt
import hashlib
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
RAW_DIR = BASE_DIR / "raw"
OUT_DIR = BASE_DIR / "out"

CLIENT_QUERIES: list[tuple[str, str]] = [
    ("claude_code", "filename:.mcp.json"),
    ("cursor", "path:.cursor filename:mcp.json"),
    ("vscode", "path:.vscode filename:mcp.json"),
    ("claude_desktop", "filename:claude_desktop_config.json"),
    ("mcp_config", "filename:mcp_config.json"),
    ("cline", "filename:cline_mcp_settings.json"),
    ("gemini_cli", "path:.gemini filename:settings.json"),
]

SIZE_BUCKETS = [
    "size:<200",
    "size:200..500",
    "size:500..1000",
    "size:>1000",
]

TARGET_UNIQUE = 2400
SEARCH_INTERVAL_SEC = 6.5


def get_gh_token() -> str:
    res = subprocess.run(
        ["gh", "auth", "token"],
        capture_output=True,
        text=True,
        check=True,
    )
    token = res.stdout.strip()
    if not token:
        raise RuntimeError("Empty gh auth token")
    return token


def gh_get_json(url: str, token: str, retries: int = 4) -> tuple[dict, dict]:
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "mcpaudit-study-collector",
    }
    for attempt in range(retries):
        req = urllib.request.Request(url, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                return data, dict(resp.headers)
        except urllib.error.HTTPError as e:
            hdrs = dict(e.headers) if e.headers else {}
            if e.code in (403, 429):
                retry_after = hdrs.get("Retry-After")
                reset = hdrs.get("X-RateLimit-Reset")
                wait = 65
                if retry_after and retry_after.isdigit():
                    wait = int(retry_after) + 2
                elif reset and reset.isdigit():
                    wait = max(5, int(reset) - int(time.time()) + 2)
                wait = min(wait, 120)
                print(f"  [rate-limit {e.code}] sleeping {wait}s...", flush=True)
                time.sleep(wait)
                continue
            if e.code >= 500 and attempt < retries - 1:
                time.sleep(3 * (attempt + 1))
                continue
            raise
        except Exception:
            if attempt < retries - 1:
                time.sleep(3 * (attempt + 1))
                continue
            raise
    raise RuntimeError(f"Failed after {retries} retries: {url}")


def parse_commit_from_html_url(html_url: str, repo: str, path: str) -> str:
    # https://github.com/OWNER/REPO/blob/COMMIT_SHA/path/to/file
    m = re.match(r"^https://github\.com/[^/]+/[^/]+/blob/([0-9a-fA-F]{7,40})/", html_url)
    return m.group(1) if m else ""


def download_raw(repo: str, commit: str, path: str) -> bytes | None:
    quoted_path = urllib.parse.quote(path, safe="/")
    url = f"https://raw.githubusercontent.com/{repo}/{commit}/{quoted_path}"
    req = urllib.request.Request(url, headers={"User-Agent": "mcpaudit-study-collector"})
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                return resp.read()
        except urllib.error.HTTPError as e:
            if e.code in (404, 410):
                return None
            if attempt < 2:
                time.sleep(1.5 * (attempt + 1))
        except Exception:
            if attempt < 2:
                time.sleep(1.5 * (attempt + 1))
    return None


WINDOWS_RESERVED = {
    "con", "prn", "aux", "nul",
    *(f"com{i}" for i in range(1, 10)),
    *(f"lpt{i}" for i in range(1, 10)),
}


def safe_rel_path(path: str) -> Path:
    parts = [p for p in path.replace("\\", "/").split("/") if p not in ("", ".", "..")]
    cleaned = []
    for p in parts:
        c = re.sub(r'[<>:"|?*\x00-\x1f]', "_", p).rstrip(" .")
        if not c or c.lower() in WINDOWS_RESERVED:
            c = "_" + c
        cleaned.append(c)
    # Keep at most last 2 path segments so Windows MAX_PATH is never hit, while preserving .cursor/mcp.json etc.
    if len(cleaned) > 2:
        cleaned = cleaned[-2:]
    return Path(*cleaned)


def fetch_commit_date(repo: str, commit: str, token: str) -> str:
    if not commit:
        return ""
    url = f"https://api.github.com/repos/{repo}/commits/{commit}"
    try:
        data, _ = gh_get_json(url, token, retries=2)
        return (
            data.get("commit", {})
            .get("committer", {})
            .get("date", "")
        )
    except Exception:
        return ""


def main() -> None:
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    token = get_gh_token()

    started_at = dt.datetime.now(dt.timezone.utc).isoformat()
    print(f"Collection started at {started_at}", flush=True)

    # Track per-query stats
    query_stats: list[dict] = []
    # Deduplicate search hits by (repo, path) first
    candidates: list[dict] = []
    seen_repo_path: set[tuple[str, str]] = set()
    forks_skipped = 0
    total_search_items = 0

    # Build (client, base_q, size_q) list
    buckets: list[tuple[str, str, str]] = []
    for client, base_q in CLIENT_QUERIES:
        for sz in SIZE_BUCKETS:
            buckets.append((client, base_q, sz))

    last_search_ts = 0.0

    def run_search_page(client: str, base_q: str, sz: str, page: int) -> tuple[int, int]:
        nonlocal last_search_ts, forks_skipped, total_search_items
        elapsed = time.time() - last_search_ts
        if elapsed < SEARCH_INTERVAL_SEC:
            time.sleep(SEARCH_INTERVAL_SEC - elapsed)
        q = f"{base_q} {sz}"
        url = (
            "https://api.github.com/search/code?"
            + urllib.parse.urlencode({"q": q, "per_page": 100, "page": page})
        )
        last_search_ts = time.time()
        data, hdrs = gh_get_json(url, token)
        total_count = int(data.get("total_count", 0))
        items = data.get("items", [])
        added = 0
        for it in items:
            total_search_items += 1
            repo_obj = it.get("repository", {})
            if repo_obj.get("fork"):
                forks_skipped += 1
                continue
            repo = repo_obj.get("full_name", "")
            path = it.get("path", "")
            html_url = it.get("html_url", "")
            commit = parse_commit_from_html_url(html_url, repo, path)
            if not repo or not path or not commit:
                continue
            key = (repo, path)
            if key in seen_repo_path:
                continue
            seen_repo_path.add(key)
            candidates.append(
                {
                    "client_type": client,
                    "repo": repo,
                    "path": path,
                    "commit": commit,
                    "query": q,
                }
            )
            added += 1
        rem = hdrs.get("X-RateLimit-Remaining", "?")
        print(
            f"  [{client}] {sz} p{page}: total_count={total_count}, returned={len(items)}, new={added}, rem={rem}",
            flush=True,
        )
        query_stats.append(
            {
                "client_type": client,
                "query": q,
                "page": page,
                "total_count": total_count,
                "returned": len(items),
                "new_repo_paths": added,
            }
        )
        return total_count, len(items)

    # Pass 1: page 1 of all 28 buckets
    buckets_with_more: list[tuple[str, str, str]] = []
    for client, base_q, sz in buckets:
        try:
            total_count, returned = run_search_page(client, base_q, sz, 1)
            if total_count > 100 and returned >= 95:
                buckets_with_more.append((client, base_q, sz))
        except Exception as e:
            print(f"  [ERROR] {client} {sz} p1: {e}", flush=True)

    print(
        f"After Pass 1: {len(candidates)} unique (repo, path) candidates from {total_search_items} hits.",
        flush=True,
    )

    # Pass 2: if candidates < 2900, fetch page 2 on largest buckets to ensure 1500-2500 unique after content dedup
    if len(candidates) < 2900 and buckets_with_more:
        # Interleave by client type so we keep balance
        by_client: dict[str, list[tuple[str, str, str]]] = {}
        for b in buckets_with_more:
            by_client.setdefault(b[0], []).append(b)
        interleaved: list[tuple[str, str, str]] = []
        while any(by_client.values()):
            for c in list(by_client.keys()):
                if by_client[c]:
                    interleaved.append(by_client[c].pop(0))
        for client, base_q, sz in interleaved:
            if len(candidates) >= 3000:
                break
            try:
                run_search_page(client, base_q, sz, 2)
            except Exception as e:
                print(f"  [ERROR] {client} {sz} p2: {e}", flush=True)

    print(
        f"Total candidates to download: {len(candidates)} (forks skipped: {forks_skipped})",
        flush=True,
    )

    # Download raw files concurrently
    def _dl(cand: dict) -> tuple[dict, bytes | None]:
        raw = download_raw(cand["repo"], cand["commit"], cand["path"])
        return cand, raw

    seen_hashes: dict[str, str] = {}
    unique_records: list[dict] = []
    download_failed = 0
    empty_files = 0
    duplicate_content = 0
    non_json_skipped = 0

    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
        for i, (cand, raw) in enumerate(pool.map(_dl, candidates), 1):
            if i % 300 == 0:
                print(
                    f"  Downloaded {i}/{len(candidates)} (unique={len(unique_records)}, dup={duplicate_content}, fail={download_failed})",
                    flush=True,
                )
            if raw is None:
                download_failed += 1
                continue
            if not raw.strip():
                empty_files += 1
                continue
            h = hashlib.sha256(raw).hexdigest()
            if h in seen_hashes:
                duplicate_content += 1
                continue
            if len(unique_records) >= 3000:
                continue
            seen_hashes[h] = cand["repo"] + "/" + cand["path"]
            rel = Path(cand["client_type"]) / h[:16] / safe_rel_path(cand["path"])
            dest = RAW_DIR / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(raw)
            unique_records.append(
                {
                    "id": h[:16],
                    "sha256": h,
                    "client_type": cand["client_type"],
                    "repo": cand["repo"],
                    "path": cand["path"],
                    "commit": cand["commit"],
                    "date": "",
                    "bytes": len(raw),
                    "local_relpath": str(rel).replace("\\", "/"),
                }
            )

    print(
        f"Download complete: {len(unique_records)} unique files (dup={duplicate_content}, fail={download_failed}, empty={empty_files})",
        flush=True,
    )

    # Fetch commit dates for unique records (concurrently, polite pool size)
    # Deduplicate (repo, commit) pairs first
    repo_commits = list({(r["repo"], r["commit"]) for r in unique_records})
    print(f"Fetching commit dates for {len(repo_commits)} unique (repo, commit) pairs...", flush=True)
    commit_dates: dict[tuple[str, str], str] = {}

    def _cd(rc: tuple[str, str]) -> tuple[tuple[str, str], str]:
        return rc, fetch_commit_date(rc[0], rc[1], token)

    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
        for i, (rc, d) in enumerate(pool.map(_cd, repo_commits), 1):
            commit_dates[rc] = d
            if i % 400 == 0:
                print(f"  Fetched {i}/{len(repo_commits)} commit dates", flush=True)

    for r in unique_records:
        r["date"] = commit_dates.get((r["repo"], r["commit"]), "")

    # Write out/index.csv (metadata only, NO file contents)
    index_path = OUT_DIR / "index.csv"
    fieldnames = [
        "id",
        "client_type",
        "repo",
        "path",
        "commit",
        "date",
        "sha256",
        "bytes",
        "local_relpath",
    ]
    with index_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        for r in unique_records:
            w.writerow(r)

    finished_at = dt.datetime.now(dt.timezone.utc).isoformat()
    by_client_counts: dict[str, int] = {}
    for r in unique_records:
        by_client_counts[r["client_type"]] = by_client_counts.get(r["client_type"], 0) + 1

    stats = {
        "started_at_utc": started_at,
        "finished_at_utc": finished_at,
        "total_search_items": total_search_items,
        "forks_skipped": forks_skipped,
        "unique_repo_paths": len(candidates),
        "download_failed": download_failed,
        "empty_files": empty_files,
        "duplicate_content_skipped": duplicate_content,
        "unique_files_saved": len(unique_records),
        "unique_files_by_client": by_client_counts,
        "queries": query_stats,
    }
    (OUT_DIR / "collection_stats.json").write_text(
        json.dumps(stats, indent=2), encoding="utf-8"
    )
    print(f"Done! Saved {len(unique_records)} unique files. Stats in out/collection_stats.json", flush=True)
    print("By client:", json.dumps(by_client_counts), flush=True)


if __name__ == "__main__":
    main()
