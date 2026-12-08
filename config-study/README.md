# MCP Client Config Study (`mcpaudit 0.11.2`)

This folder contains the cleaned aggregate results, accuracy audit labels, methodology, and collection/analysis scripts for a study of **2,847 unique public MCP client configuration files** collected from GitHub and audited with [`mcpaudit` 0.11.2](https://github.com/Pyhroff/mcpaudit).

## Contents

- `summary.md` — Aggregate findings, `0.11.1` vs `0.11.2` comparison table, rule prevalence (`MCP101`–`MCP108`), `MCP101` rates and top packages reported both with and without the 1,721-server merged catalog file, `MCP105` registry metadata, and stratified audit precision.
- `results.json` — Machine-readable aggregate counts, with/without-catalog breakdowns, `MCP105` npm/PyPI lookups, and accuracy audit results.
- `labels.csv` — Manual true-positive / false-positive audit of 63 stratified findings (`id, rule, severity, verdict, reason` only).
- `METHOD.md` — Exact GitHub code search queries, pipeline counts, deduplication rules, random seed (`20261208112`), and study limitations.
- `scripts/` — Reproducible collection, batch audit, analysis, sampling, and report-generation scripts (`collect.py`, `run_audit.py`, `analyze.py`, `sample_audit.py`, `write_outputs.py`).

## Privacy & Raw Data

Raw configuration files (`raw/`) and the file index (`index.csv`) are **not published** because some public configuration files in the corpus contain real plain-text credentials. No credential values, masked secret prefixes, publisher names, emails, repository names, or file paths are published anywhere in this folder.
