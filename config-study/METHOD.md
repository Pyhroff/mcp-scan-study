# Methodology (`METHOD.md`)

## 1. Tooling and Environment

- **Scanner:** `pyhroff-mcpaudit==0.11.2` installed via `pipx` (re-run on the identical 2,847-file raw corpus originally audited on `0.11.0` and `0.11.1`).
- **Collection window (UTC):** `2026-12-08T07:22:46.802321+00:00` to `2026-12-08T07:32:35.780291+00:00`.
- **Data handling:** Raw configuration files remain strictly local and gitignored; they are never committed, pushed, or published because some contain real credentials. No credentials were printed, tested, or used; no publisher names, emails, repository names, or file paths are published; and no repository owners were contacted. npm and PyPI were queried only for public metadata about the look-alike package names (`MCP105`).

## 2. GitHub Code Search Queries

Authenticated GitHub REST Code Search (`/search/code`, `per_page=100`, >=6.5s pacing between search calls) was run across 7 client config patterns, each split into 4 byte-size buckets (`size:<200`, `size:200..500`, `size:500..1000`, `size:>1000`) to work around GitHub's 1,000-result-per-query cap. Forks were excluded.

| Client Type | Base Query | Size Buckets | Unique Files Collected |
|---|---|---|---:|
| `claude_code` | `filename:.mcp.json` | `<200`, `200..500`, `500..1000`, `>1000` | 459 |
| `cursor` | `path:.cursor filename:mcp.json` | `<200`, `200..500`, `500..1000`, `>1000` | 471 |
| `vscode` | `path:.vscode filename:mcp.json` | `<200`, `200..500`, `500..1000`, `>1000` | 468 |
| `claude_desktop` | `filename:claude_desktop_config.json` | `<200`, `200..500`, `500..1000`, `>1000` | 391 |
| `mcp_config` | `filename:mcp_config.json` | `<200`, `200..500`, `500..1000`, `>1000` | 386 |
| `cline` | `filename:cline_mcp_settings.json` | `<200`, `200..500`, `500..1000`, `>1000` | 277 |
| `gemini_cli` | `path:.gemini filename:settings.json` | `<200`, `200..500`, `500..1000`, `>1000` | 395 |

Pass 1 fetched page 1 (up to 100 items) of all 28 `(client_type, size_bucket)` queries (2,719 unique `(repo, path)` candidates). Pass 2 fetched page 2 of the first 3 `size:<200` buckets (`claude_code`, `cursor`, `vscode`) to reach 3,019 candidates before content deduplication.

## 3. Pipeline Counts at Each Step (`mcpaudit 0.11.2`)

| Stage | Count | Notes |
|---|---:|---|
| Raw search result items returned | 3,021 | Across 31 `/search/code` requests |
| Forks skipped | 0 | GitHub code search excludes forks by default |
| Unique `(repo, path)` candidates | 3,019 | Deduplicated by `(owner/repo, path)` |
| Download failures / empty files | 0 | Fetched at the default-branch commit SHA |
| Exact content duplicates removed | 172 | SHA-256 hash of raw file bytes (first occurrence retained) |
| **Unique files saved locally** | **2,847** | Raw files kept local only; not published |
| Files triggering `mcpaudit` CLI errors | 1 | 1 usage error (`rc=2`) on a file whose relative path contains a literal `~` segment expanded by the CLI path handler (persisted after adding `--`) |
| **Files scanned by `mcpaudit config`** | **2,846** | Run in 57 batches of 50 files with `--` before paths and per-file retry |
| Files with JSON/JSONC parse errors | 70 | Reported in `mcpaudit` output `files[].error` |
| Files containing >=1 MCP server | 2,510 | Non-empty server tables (`mcpServers`, `servers`, `mcp.servers`, `projects.*.mcpServers`) |
| **Total MCP servers audited** | **8,272** | **6,551** excluding 1 merged catalog file with 1,721 server entries |
| **Total findings** | **3,407** | 150 critical, 41 high, 3057 medium, 159 low |

## 4. Deduplication Rule & Catalog Sensitivity

1. Search hits were deduplicated by `(repository_full_name, file_path)`.
2. Downloaded raw files were deduplicated by **SHA-256 hash of raw bytes** (`hashlib.sha256(raw).hexdigest()`), retaining the first occurrence.
3. One collected file is a merged catalog containing 1,721 server entries (20.8% of all 8,272 servers). To prevent that single file from skewing server-level percentages or top-package rankings, `results.json` and `summary.md` report all server-level and `MCP101` metrics both **with** and **without** that catalog file (identified purely by having `>=500` servers in a single file).

## 5. Accuracy Audit Procedure

- **Random seed:** `20261208112` (`random.Random(20261208112)` in `scripts/sample_audit.py`), chosen before running `mcpaudit 0.11.2`.
- **Stratified quotas:** 20 `MCP102` findings, all 3 `MCP105` findings, and 8 findings each from `MCP101`, `MCP103`, `MCP104`, `MCP107`, and `MCP108` (`MCP106` had 0 findings; total `n=63`).
- **Credential safety:** For `MCP102`, raw credential values were never printed or recorded. Each finding was audited from redacted structural metadata (value length, Shannon entropy, character classes, UUID/JWT/known-prefix flags, SOPS `ENC[...]` flag, placeholder/dummy-word flags, localhost URL flag).
- **Published labels:** `labels.csv` contains only `id, rule, severity, verdict, reason` (no repository names, file paths, server names, or credential values).

## 6. Limitations and Threats to Validity

1. **GitHub code search ranking and capping:** GitHub `/search/code` caps results at 1,000 per query and ranks by internal relevance rather than uniform random sampling.
2. **Default branch and public repositories only:** Private repos, non-default branches, and local-only configs are excluded.
3. **Templates, examples, catalogs, and encrypted files:** Public repos frequently commit `.example`, `.template`, backup files, test fixtures, merged catalogs, and SOPS-encrypted `.enc` configs. `0.11.2` eliminated single-case placeholders, localhost/template URLs, and stand-in home paths, raising overall stratified precision from 77.8% to 93.7%; the remaining `MCP102` FPs in the sample were one SOPS `ENC[...]` ciphertext and three dummy-word strings containing digits or symbols.
4. **Git-repository severity elevation:** Because all downloaded files originate from public GitHub repositories and were scanned inside a local git workspace, `mcpaudit` classifies all `MCP102` findings as `critical`.
5. **Static analysis scope:** `mcpaudit config` does not start servers, verify whether flagged credentials are active, or observe network-layer encryption (such as Tailscale/WireGuard tunnels).
6. **Registry metadata point-in-time:** `MCP105` npm and PyPI lookups reflect registry state on `2026-12-08`.
7. **Filters tuned on this corpus:** The `0.11.2` placeholder and dev-default filters were designed from the `0.11.1` false positives in this same corpus. The fresh sample (new seed) measures the new findings, but the gain is likely smaller on configs the filters were not designed from.
8. **Precision only, small samples:** The audit labels reported findings, so it measures precision, not recall. The findings `0.11.2` stopped reporting (82 `MCP102`, 2 `MCP103`, 5 `MCP104`) were not labelled, so some real credentials may have been dropped. With 8 findings per rule, 8/8 has a 95% Wilson interval of 67.6% to 100%; `MCP102` at 16/20 is 58.4% to 91.9%. The stratified total (59/63) weights each rule by its sample quota, not by how often it fires, so it is not the precision of a typical report.
