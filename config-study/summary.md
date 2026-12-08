# Public MCP Client Config Study (`mcpaudit 0.11.2`)

Collected **2,847** unique public MCP configuration files from GitHub (deduplicated by SHA-256 content hash, excluding forks) on `2026-12-08`. **2,846** files were scanned by `mcpaudit config` v`0.11.2` (1 CLI path-expansion error on a literal `~` directory segment; 70 JSON/JSONC parse errors), covering **2,510** files with at least one server and **8,272** configured MCP servers (**6,551** excluding one merged catalog file containing 1,721 server entries).

## Headline Findings

- **Unpinned package launches (`MCP101`):** **94.56%** with the merged catalog (3,006 / 3,179) and **93.85%** without it (2,425 / 2,584) of package- or image-launching servers (`npx`/`uvx`/`docker` families) run unpinned or `@latest`/`:latest`.
- **High/critical findings:** **123** files (**4.32%** of checked files; **4.9%** of files with servers) had at least one `high` or `critical` finding (97 with `critical`, 32 with `high`).
- **Plain-text credentials (`MCP102`):** **97** files (**3.41%** of checked files; **3.86%** of files with servers) contained a flagged plain-text credential across 150 servers. Manual audit precision on `MCP102` rose to **80.0% (16/20)** in `0.11.2` (up from `50.0% (10/20)` in `0.11.1`).
- **Look-alike packages (`MCP105`):** **2** distinct look-alike package names appeared across **3** server entries (`playwright-mcp` and `stripe-mcp`); both exist on npm (and `playwright-mcp` on PyPI). A look-alike name is a typo risk, not evidence of malware.
- **Accuracy audit:** Across a stratified random sample of **63** findings (`seed=20261208112`), **59/63** were true positives (**93.7%** precision, up from `77.8% (49/63)` in `0.11.1`).

## Version Comparison: `mcpaudit 0.11.1` vs `0.11.2`

Re-run on the identical 2,847-file corpus after `0.11.2` tightened placeholder/dev-default filters in `MCP102`, `MCP103`, and `MCP104`:

| Rule | Findings (`0.11.1`) | Findings (`0.11.2`) | Files (`0.11.1`) | Files (`0.11.2`) | Precision (`0.11.1`) | Precision (`0.11.2`) |
|---|---:|---:|---:|---:|---:|---:|
| `MCP101` | 3,007 | 3,007 | 954 | 954 | 100.0% (8/8) | 100.0% (8/8) |
| `MCP102` | 232 | 150 | 134 | 97 | 50.0% (10/20) | 80.0% (16/20) |
| `MCP103` | 22 | 20 | 18 | 16 | 75.0% (6/8) | 100.0% (8/8) |
| `MCP104` | 23 | 18 | 16 | 14 | 75.0% (6/8) | 100.0% (8/8) |
| `MCP105` | 3 | 3 | 3 | 3 | 100.0% (3/3) | 100.0% (3/3) |
| `MCP106` | 0 | 0 | 0 | 0 | — | — |
| `MCP107` | 16 | 16 | 11 | 11 | 100.0% (8/8) | 100.0% (8/8) |
| `MCP108` | 193 | 193 | 103 | 103 | 100.0% (8/8) | 100.0% (8/8) |
| **Total** | **3,496** | **3,407** | **160** *(high/crit)* | **123** *(high/crit)* | **77.8% (49/63)** | **93.7% (59/63)** |

## 1. Files and Servers Checked by Client Type

| Client Type | Files Checked | Parse Errors | Files w/ Servers | Servers Checked | Files w/ Any Finding | Files w/ High or Critical |
|---|---:|---:|---:|---:|---:|---:|
| `claude_code` | 459 | 18 | 430 | 1,330 | 169 | 19 |
| `claude_desktop` | 391 | 20 | 359 | 938 | 124 | 16 |
| `cline` | 276 | 5 | 260 | 572 | 159 | 31 |
| `cursor` | 471 | 1 | 462 | 1,321 | 219 | 23 |
| `gemini_cli` | 395 | 2 | 222 | 416 | 105 | 8 |
| `mcp_config` | 386 | 17 | 325 | 2,574 | 95 | 13 |
| `vscode` | 468 | 7 | 452 | 1,121 | 184 | 13 |
| **Total** | **2,846** | **70** | **2,510** | **8,272** *(6,551 excl. catalog)* | **1,055** | **123** |

## 2. Rule Prevalence (`MCP101`–`MCP108`)

| Rule | Description | Findings | Servers (w/ Catalog) | Share of Servers (w/ Catalog) | Servers (Excl. Catalog) | Share of Servers (Excl. Catalog) | Files Affected | Share of Files Checked |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| `MCP101` | Unpinned package or image | 3,007 | 3,006 | 36.34% | 2,425 | 37.02% | 954 | 33.52% |
| `MCP102` | Plain-text credential | 150 | 150 | 1.81% | 142 | 2.17% | 97 | 3.41% |
| `MCP103` | Whole drive or home folder access | 20 | 16 | 0.19% | 16 | 0.24% | 16 | 0.56% |
| `MCP104` | Remote server over plain HTTP | 18 | 18 | 0.22% | 18 | 0.27% | 14 | 0.49% |
| `MCP105` | Look-alike package name | 3 | 3 | 0.04% | 3 | 0.05% | 3 | 0.11% |
| `MCP106` | Remote script piped to shell | 0 | 0 | 0.00% | 0 | 0.00% | 0 | 0.00% |
| `MCP107` | Risky container options | 16 | 16 | 0.19% | 15 | 0.23% | 11 | 0.39% |
| `MCP108` | Auto-approved tools | 193 | 193 | 2.33% | 168 | 2.56% | 103 | 3.62% |

Files with at least one `high` or `critical` finding: **123 / 2,846** (**4.32%** of all checked files; **4.9%** of the 2,510 files containing servers). Strictly `high`: 32 files; `critical`: 97 files (6 files had both).

## 3. `MCP101` — Unpinned Packages and Images (With and Without Merged Catalog)

### With Merged Catalog (All 2,846 Checked Files / 8,272 Servers)

| Ecosystem | Package/Image Specs | Pinned | Unpinned / Mutable | No Version/Tag | `@latest` / `:latest` | Other Range | Unpinned Share |
|---|---:|---:|---:|---:|---:|---:|---:|
| npm (`npx`/`bunx`/`pnpm dlx`/etc.) | 2,505 | 124 | 2,381 | 1,784 | 585 | 12 | **95.05%** |
| PyPI (`uvx`/`uv tool run`/`pipx run`) | 419 | 36 | 383 | 311 | 62 | 10 | **91.41%** |
| Docker / Podman (`docker run`) | 257 | 14 | 243 | 168 | 75 | 0 | **94.55%** |
| **All package-launching servers** | **3,179** *(servers)* | **173** | **3,006** | — | — | — | **94.56%** |

### Without Merged Catalog (2,845 Files / 6,551 Servers)

| Ecosystem | Package/Image Specs | Pinned | Unpinned / Mutable | No Version/Tag | `@latest` / `:latest` | Other Range | Unpinned Share |
|---|---:|---:|---:|---:|---:|---:|---:|
| npm (`npx`/`bunx`/`pnpm dlx`/etc.) | 2,116 | 118 | 1,998 | 1,458 | 530 | 10 | **94.42%** |
| PyPI (`uvx`/`uv tool run`/`pipx run`) | 318 | 29 | 289 | 227 | 52 | 10 | **90.88%** |
| Docker / Podman (`docker run`) | 152 | 13 | 139 | 104 | 35 | 0 | **91.45%** |
| **All package-launching servers** | **2,584** *(servers)* | **159** | **2,425** | — | — | — | **93.85%** |

### Top 20 Unpinned Packages (With vs Without Merged Catalog)

| Rank | Package (With Catalog) | Eco | Servers | Files | Package (Without Catalog) | Eco | Servers | Files |
|---:|---|---|---:|---:|---|---|---:|---:|
| 1 | `@modelcontextprotocol/server-filesystem` | npm | 143 | 136 | `@modelcontextprotocol/server-filesystem` | npm | 142 | 135 |
| 2 | `@playwright/mcp` | npm | 139 | 137 | `@playwright/mcp` | npm | 139 | 137 |
| 3 | `@upstash/context7-mcp` | npm | 139 | 138 | `@upstash/context7-mcp` | npm | 138 | 137 |
| 4 | `mcp-remote` | npm | 138 | 61 | `mcp-remote` | npm | 131 | 60 |
| 5 | `@modelcontextprotocol/server-sequential-thinking` | npm | 102 | 102 | `@modelcontextprotocol/server-sequential-thinking` | npm | 101 | 101 |
| 6 | `@modelcontextprotocol/server-github` | npm | 92 | 92 | `@modelcontextprotocol/server-github` | npm | 92 | 92 |
| 7 | `@modelcontextprotocol/server-memory` | npm | 75 | 75 | `@modelcontextprotocol/server-memory` | npm | 74 | 74 |
| 8 | `chrome-devtools-mcp` | npm | 64 | 61 | `chrome-devtools-mcp` | npm | 64 | 61 |
| 9 | `@modelcontextprotocol/server-postgres` | npm | 39 | 35 | `@modelcontextprotocol/server-postgres` | npm | 39 | 35 |
| 10 | `shadcn` | npm | 35 | 35 | `shadcn` | npm | 35 | 35 |
| 11 | `task-master-ai` | npm | 34 | 33 | `task-master-ai` | npm | 33 | 32 |
| 12 | `ghcr.io/github/github-mcp-server` | docker | 33 | 33 | `ghcr.io/github/github-mcp-server` | docker | 33 | 33 |
| 13 | `mcp-server-fetch` | pypi | 32 | 30 | `mcp-server-git` | pypi | 30 | 30 |
| 14 | `mcp-server-git` | pypi | 31 | 31 | `mcp-server-fetch` | pypi | 29 | 29 |
| 15 | `tsx` | npm | 29 | 16 | `@supabase/mcp-server-supabase` | npm | 26 | 26 |
| 16 | `@supabase/mcp-server-supabase` | npm | 26 | 26 | `@modelcontextprotocol/server-puppeteer` | npm | 25 | 24 |
| 17 | `@modelcontextprotocol/server-puppeteer` | npm | 26 | 25 | `code-review-graph` | pypi | 22 | 22 |
| 18 | `code-review-graph` | pypi | 22 | 22 | `tsx` | npm | 21 | 15 |
| 19 | `@modelcontextprotocol/server-brave-search` | npm | 21 | 21 | `@modelcontextprotocol/server-brave-search` | npm | 21 | 21 |
| 20 | `@smithery/cli` | npm | 21 | 10 | `next-devtools-mcp` | npm | 17 | 17 |

## 4. `MCP102` — Plain-Text Credentials (Totals Only)

**97** unique files contained at least one flagged plain-text credential (150 server-level findings). No credential values or repository names are recorded.

| Token Type | Files | Hits |
|---|---:|---:|
| credential | 75 | 123 |
| JWT | 11 | 13 |
| URL secret query parameter | 4 | 7 |
| GitHub token | 4 | 4 |
| password in URL | 2 | 2 |
| OpenAI API key | 2 | 2 |
| Stripe key | 2 | 2 |
| Google API key | 2 | 2 |
| Notion token | 1 | 1 |
| Perplexity API key | 1 | 1 |

## 5. `MCP105` — Look-Alike Package Names (Registry Metadata Only)

A look-alike name is a typo risk, not evidence of malware.

| Look-Alike Package | Official Package | Servers | Files | Exists on npm/PyPI | First Publish Date (UTC) | Weekly Downloads |
|---|---|---:|---:|---|---|---:|
| `playwright-mcp` | `@playwright/mcp` | 2 | 2 | npm, PyPI | npm: 2025-03-12; PyPI: 2025-03-13 | npm: 12,094; PyPI: 340 |
| `stripe-mcp` | `@stripe/mcp` | 1 | 1 | npm | npm: 2026-06-01 | npm: 23 |

## 6. Top 20 Most-Configured Servers (With vs Without Merged Catalog)

### By Package / Image Name

| Rank | Package (With Catalog) | Servers | Files | Package (Without Catalog) | Servers | Files |
|---:|---|---:|---:|---|---:|---:|
| 1 | `@playwright/mcp` | 150 | 148 | `@playwright/mcp` | 150 | 148 |
| 2 | `@upstash/context7-mcp` | 149 | 147 | `@upstash/context7-mcp` | 147 | 146 |
| 3 | `@modelcontextprotocol/server-filesystem` | 145 | 138 | `@modelcontextprotocol/server-filesystem` | 144 | 137 |
| 4 | `mcp-remote` | 139 | 61 | `mcp-remote` | 132 | 60 |
| 5 | `@modelcontextprotocol/server-sequential-thinking` | 103 | 103 | `@modelcontextprotocol/server-sequential-thinking` | 102 | 102 |
| 6 | `@modelcontextprotocol/server-github` | 95 | 95 | `@modelcontextprotocol/server-github` | 95 | 95 |
| 7 | `@modelcontextprotocol/server-memory` | 76 | 76 | `@modelcontextprotocol/server-memory` | 75 | 75 |
| 8 | `chrome-devtools-mcp` | 71 | 68 | `chrome-devtools-mcp` | 71 | 68 |
| 9 | `@modelcontextprotocol/server-postgres` | 39 | 35 | `@modelcontextprotocol/server-postgres` | 39 | 35 |
| 10 | `shadcn` | 36 | 36 | `shadcn` | 36 | 36 |
| 11 | `ghcr.io/github/github-mcp-server` | 36 | 36 | `ghcr.io/github/github-mcp-server` | 36 | 36 |
| 12 | `mcp-server-fetch` | 34 | 32 | `task-master-ai` | 33 | 32 |
| 13 | `task-master-ai` | 34 | 33 | `mcp-server-fetch` | 31 | 31 |
| 14 | `mcp-server-git` | 31 | 31 | `mcp-server-git` | 30 | 30 |
| 15 | `tsx` | 29 | 16 | `@supabase/mcp-server-supabase` | 26 | 26 |
| 16 | `@modelcontextprotocol/server-puppeteer` | 27 | 26 | `@modelcontextprotocol/server-puppeteer` | 26 | 25 |
| 17 | `@supabase/mcp-server-supabase` | 26 | 26 | `code-review-graph` | 26 | 26 |
| 18 | `code-review-graph` | 26 | 26 | `@modelcontextprotocol/server-brave-search` | 22 | 22 |
| 19 | `@modelcontextprotocol/server-brave-search` | 22 | 22 | `tsx` | 21 | 15 |
| 20 | `next-devtools-mcp` | 21 | 21 | `next-devtools-mcp` | 21 | 21 |

### By Configured Server Key Name

| Rank | Server Key (With Catalog) | Servers | Files | Server Key (Without Catalog) | Servers | Files |
|---:|---|---:|---:|---|---:|---:|
| 1 | `github` | 234 | 234 | `github` | 233 | 233 |
| 2 | `context7` | 199 | 197 | `context7` | 197 | 196 |
| 3 | `playwright` | 186 | 186 | `playwright` | 185 | 185 |
| 4 | `filesystem` | 139 | 139 | `filesystem` | 138 | 138 |
| 5 | `sequential-thinking` | 98 | 98 | `sequential-thinking` | 97 | 97 |
| 6 | `memory` | 88 | 88 | `memory` | 87 | 87 |
| 7 | `chrome-devtools` | 67 | 67 | `chrome-devtools` | 67 | 67 |
| 8 | `fetch` | 59 | 59 | `code-review-graph` | 59 | 59 |
| 9 | `code-review-graph` | 59 | 59 | `fetch` | 58 | 58 |
| 10 | `git` | 48 | 48 | `git` | 47 | 47 |
| 11 | `supabase` | 48 | 48 | `supabase` | 47 | 47 |
| 12 | `postgres` | 39 | 39 | `shadcn` | 38 | 38 |
| 13 | `shadcn` | 38 | 38 | `postgres` | 38 | 38 |
| 14 | `serena` | 38 | 38 | `serena` | 37 | 37 |
| 15 | `sentry` | 37 | 37 | `sentry` | 36 | 36 |
| 16 | `figma` | 36 | 36 | `figma` | 35 | 35 |
| 17 | `puppeteer` | 35 | 35 | `puppeteer` | 34 | 34 |
| 18 | `notion` | 32 | 31 | `notion` | 30 | 30 |
| 19 | `brave-search` | 29 | 29 | `brave-search` | 28 | 28 |
| 20 | `sqlite` | 25 | 25 | `deepwiki` | 25 | 25 |

## 7. Stratified Accuracy Audit (63 Sampled Findings)

**63** findings were sampled deterministically (`seed=20261208112`): **20** from `MCP102`, **all 3** from `MCP105`, and **8** each from `MCP101`, `MCP103`, `MCP104`, `MCP107`, and `MCP108` (`MCP106` had 0 findings). `MCP102` values were never printed or recorded, audited via redacted structural metadata only. Per-finding verdicts are in `labels.csv`.

| Rule | Sampled (n) | True Positives | False Positives | Precision |
|---|---:|---:|---:|---:|
| `MCP101` | 8 | 8 | 0 | **100.0% (8/8)** |
| `MCP102` | 20 | 16 | 4 | **80.0% (16/20)** |
| `MCP103` | 8 | 8 | 0 | **100.0% (8/8)** |
| `MCP104` | 8 | 8 | 0 | **100.0% (8/8)** |
| `MCP105` | 3 | 3 | 0 | **100.0% (3/3)** |
| `MCP107` | 8 | 8 | 0 | **100.0% (8/8)** |
| `MCP108` | 8 | 8 | 0 | **100.0% (8/8)** |
| **Total (Stratified)** | **63** | **59** | **4** | **93.7% (59/63)** |
