"""Write out/labels.csv, update out/results.json with precision & 0.11.1 vs 0.11.2 comparison,
and generate out/summary.md, out/METHOD.md, and out/README.md.

Strict privacy:
- labels.csv has ONLY these columns: id, rule, severity, verdict, reason.
- Never include publisher names, emails, repository names, file paths, or credential values.
"""
from __future__ import annotations

import csv
import json
from pathlib import Path

from sample_audit import QUOTAS, SEED, sample_findings

BASE = Path(__file__).resolve().parent
OUT = BASE / "out"

# Hand-audited verdicts for the 63 stratified sampled findings on mcpaudit 0.11.2 (seed=20261208112)
AUDIT_VERDICTS: dict[int, tuple[str, str]] = {
    # MCP101 (8/8 TP)
    1: ("TP", "npx -y @modelcontextprotocol/server-postgres has no version pin"),
    2: ("TP", "docker run mcp/kubernetes has no image tag (mutable :latest)"),
    3: ("TP", "npx -y mcp-deepwiki@latest uses mutable @latest tag"),
    4: ("TP", "docker run py-mcp-naver-search has no image tag (mutable :latest)"),
    5: ("TP", "npx @agentdeskai/browser-tools-mcp@latest uses mutable @latest tag"),
    6: ("TP", "npx -y @modelcontextprotocol/server-memory has no version pin"),
    7: ("TP", "npx -y mcp-notify has no version pin"),
    8: ("TP", "npx -y --package=task-master-ai has no version pin"),
    # MCP102 (16/20 TP) — strictly redacted, zero values/repos/paths/server names
    9: ("TP", "25-char known-prefix API key (4.45 bits entropy) stored in plain text"),
    10: ("FP", "SOPS-encrypted ciphertext (ENC[...]) in encrypted config file, not plain text"),
    11: ("TP", "9-char non-default password in PostgreSQL URL targeting host.docker.internal"),
    12: ("TP", "36-char UUID API key in URL query parameter passed to remote launcher"),
    13: ("TP", "8-char mixed-case alphanumeric password stored in plain text"),
    14: ("TP", "32-char high-entropy (4.69 bits) API key stored in plain text"),
    15: ("TP", "20-char mixed alphanumeric/symbol Bearer token in committed backup config"),
    16: ("TP", "43-char alphanumeric/symbol API key passed via CLI --api-key argument"),
    17: ("TP", "14-char alphanumeric/symbol API key (3.81 bits entropy) stored in plain text"),
    18: ("TP", "10-char mixed-case alphanumeric password in committed backup config"),
    19: ("TP", "28-char high-entropy (4.48 bits) Authorization header credential"),
    20: ("TP", "43-char high-entropy (4.90 bits) API key stored in plain text"),
    21: ("TP", "32-char hex/alphanumeric token in URL query parameter"),
    22: ("TP", "925-char signed JWT (5.83 bits entropy) stored in plain text"),
    23: ("TP", "10-char mixed-case alphanumeric password in committed backup config"),
    24: ("FP", "13-char password containing dummy/placeholder word inside merged catalog"),
    25: ("FP", "9-char password containing dummy/placeholder word in local dev config"),
    26: ("TP", "36-char UUID API key passed via CLI --key argument"),
    27: ("FP", "30-char lowercase/symbol string (no digits) containing dummy word"),
    28: ("TP", "43-char high-entropy (4.91 bits) database password stored in plain text"),
    # MCP103 (8/8 TP)
    29: ("TP", "Passes Windows user home directory to filesystem server"),
    30: ("TP", "Passes Windows user home directory to filesystem server"),
    31: ("TP", "Passes Windows user home directory to filesystem server"),
    32: ("TP", "Passes entire C:\\ drive root to filesystem server"),
    33: ("TP", "Passes entire C:\\ drive root to filesystem server"),
    34: ("TP", "Passes /home/agent home directory to filesystem server"),
    35: ("TP", "Passes Windows user home directory to filesystem server"),
    36: ("TP", "Passes entire C:\\ drive root to filesystem server"),
    # MCP104 (8/8 TP)
    37: ("TP", "Plain http:// to public remote domain"),
    38: ("TP", "Plain http:// to public remote domain"),
    39: ("TP", "Plain http:// to Tailscale FQDN (WireGuard layer not visible to static check)"),
    40: ("TP", "Plain http:// to host.docker.internal over non-loopback hostname"),
    41: ("TP", "Plain http:// to public remote domain"),
    42: ("TP", "Plain http:// to LAN IP address"),
    43: ("TP", "Plain http:// to private IP address with auth header"),
    44: ("TP", "Plain http:// to LAN IP address"),
    # MCP105 (3/3 TP — all findings)
    45: ("TP", "Unofficial look-alike stripe-mcp (live on npm) vs official @stripe/mcp"),
    46: ("TP", "Unofficial look-alike playwright-mcp (live on npm and PyPI) vs official @playwright/mcp"),
    47: ("TP", "Unofficial look-alike playwright-mcp vs official @playwright/mcp (uses --no-install)"),
    # MCP107 (8/8 TP)
    48: ("TP", "docker run with --network host exposes host network namespace"),
    49: ("TP", "docker run with --network host exposes host network namespace"),
    50: ("TP", "docker run with --network host exposes host network namespace"),
    51: ("TP", "docker run with --network=host exposes host network namespace"),
    52: ("TP", "docker run with --network host exposes host network namespace"),
    53: ("TP", "docker run with --network host exposes host network namespace"),
    54: ("TP", "docker run bind-mounts entire host ${HOME} into container"),
    55: ("TP", "docker run bind-mounts /var/run/docker.sock (host root equivalent)"),
    # MCP108 (8/8 TP)
    56: ("TP", "autoApprove list enables 28 tools without user confirmation"),
    57: ("TP", "autoApprove list enables 5 write/read tools without user confirmation"),
    58: ("TP", "autoApprove list enables 12 filesystem read/write tools without confirmation"),
    59: ("TP", "autoApprove list enables send_message tool without confirmation"),
    60: ("TP", "autoApprove list enables 3 workspace tools without confirmation"),
    61: ("TP", "autoApprove list enables 7 issue/file tools without confirmation"),
    62: ("TP", "autoApprove list enables 4 web/code analysis tools without confirmation"),
    63: ("TP", "trust: true auto-approves all tools from remote server including future additions"),
}

RULE_NAMES = {
    "MCP101": "Unpinned package or image",
    "MCP102": "Plain-text credential",
    "MCP103": "Whole drive or home folder access",
    "MCP104": "Remote server over plain HTTP",
    "MCP105": "Look-alike package name",
    "MCP106": "Remote script piped to shell",
    "MCP107": "Risky container options",
    "MCP108": "Auto-approved tools",
}

ALL_RULES = [f"MCP10{i}" for i in range(1, 9)]


def fmt_prec(st: dict | None) -> str:
    if not st or not st.get("sampled"):
        return "—"
    return f"{st['precision_pct']:.1f}% ({st['tp']}/{st['sampled']})"


def main() -> None:
    merged = json.loads((OUT / "merged_report.json").read_text(encoding="utf-8"))
    chosen = sample_findings(merged)

    labels_rows = []
    precision_by_rule: dict[str, dict] = {}
    rule_tallies: dict[str, list[int]] = {}
    total_tp = 0
    total_n = 0

    for sid, (_, f) in enumerate(chosen, 1):
        rule = f.get("rule", "")
        sev = f.get("severity", "")
        verdict, reason = AUDIT_VERDICTS[sid]
        rule_tallies.setdefault(rule, [0, 0])
        if verdict == "TP":
            rule_tallies[rule][0] += 1
            total_tp += 1
        else:
            rule_tallies[rule][1] += 1
        total_n += 1
        labels_rows.append(
            {
                "id": sid,
                "rule": rule,
                "severity": sev,
                "verdict": verdict,
                "reason": reason,
            }
        )

    for rule in QUOTAS:
        tp, fp = rule_tallies.get(rule, [0, 0])
        n = tp + fp
        precision_by_rule[rule] = {
            "sampled": n,
            "tp": tp,
            "fp": fp,
            "precision_pct": round(100.0 * tp / n, 1) if n else None,
        }

    # Write out/labels.csv with ONLY: id, rule, severity, verdict, reason
    labels_path = OUT / "labels.csv"
    with labels_path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["id", "rule", "severity", "verdict", "reason"])
        w.writeheader()
        w.writerows(labels_rows)

    # Load 0.11.1 baseline for 0.11.1 vs 0.11.2 comparison
    r0111_path = OUT / "results_0_11_1.json"
    r0111 = json.loads(r0111_path.read_text(encoding="utf-8")) if r0111_path.exists() else None

    results_path = OUT / "results.json"
    results = json.loads(results_path.read_text(encoding="utf-8"))
    results["accuracy_audit"] = {
        "seed": SEED,
        "total_sampled": total_n,
        "total_tp": total_tp,
        "total_fp": total_n - total_tp,
        "overall_precision_pct": round(100.0 * total_tp / total_n, 1) if total_n else 0.0,
        "by_rule": precision_by_rule,
    }

    if r0111:
        comp_rules = {}
        for r in ALL_RULES:
            comp_rules[r] = {
                "findings_0_11_1": r0111["by_rule"][r]["findings"],
                "findings_0_11_2": results["by_rule"][r]["findings"],
                "files_0_11_1": r0111["by_rule"][r]["files_affected"],
                "files_0_11_2": results["by_rule"][r]["files_affected"],
                "precision_0_11_1": r0111["accuracy_audit"]["by_rule"].get(r),
                "precision_0_11_2": precision_by_rule.get(r),
            }
        results["comparison_0_11_1_vs_0_11_2"] = {
            "totals": {
                "files_checked_0_11_1": r0111["totals"]["files_checked"],
                "files_checked_0_11_2": results["totals"]["files_checked"],
                "cli_crashes_0_11_1": r0111["totals"]["cli_crash_files"],
                "cli_crashes_0_11_2": results["totals"]["cli_crash_files"],
                "total_findings_0_11_1": r0111["totals"]["total_findings"],
                "total_findings_0_11_2": results["totals"]["total_findings"],
                "files_high_or_critical_0_11_1": r0111["totals"]["files_with_high_or_critical"],
                "files_high_or_critical_0_11_2": results["totals"]["files_with_high_or_critical"],
                "overall_precision_0_11_1": {
                    "tp": r0111["accuracy_audit"]["total_tp"],
                    "sampled": r0111["accuracy_audit"]["total_sampled"],
                    "precision_pct": r0111["accuracy_audit"]["overall_precision_pct"],
                },
                "overall_precision_0_11_2": {
                    "tp": total_tp,
                    "sampled": total_n,
                    "precision_pct": results["accuracy_audit"]["overall_precision_pct"],
                },
            },
            "by_rule": comp_rules,
        }

    results_path.write_text(json.dumps(results, indent=2), encoding="utf-8")

    # Write out/summary.md
    t = results["totals"]
    m101 = results["mcp101"]
    wc = results["without_catalog"]
    m101_nc = wc["mcp101"]
    m102 = results["mcp102"]
    m105 = results["mcp105"]
    acc = results["accuracy_audit"]

    lines: list[str] = []
    lines.append("# Public MCP Client Config Study (`mcpaudit 0.11.2`)")
    lines.append("")
    lines.append(
        f"Collected **{t['unique_files_collected']:,}** unique public MCP configuration files from GitHub "
        f"(deduplicated by SHA-256 content hash, excluding forks) on `{results['collection_started_utc'][:10]}`. "
        f"**{t['files_checked']:,}** files were scanned by `mcpaudit config` v`{results['mcpaudit_version']}` "
        f"({t['cli_crash_files']} CLI path-expansion error on a literal `~` directory segment; {t['files_parse_error']} JSON/JSONC parse errors), "
        f"covering **{t['files_with_servers']:,}** files with at least one server and **{t['servers_checked']:,}** configured MCP servers "
        f"(**{t['servers_checked_without_catalog']:,}** excluding one merged catalog file containing 1,721 server entries)."
    )
    lines.append("")
    lines.append("## Headline Findings")
    lines.append("")
    lines.append(
        f"- **Unpinned package launches (`MCP101`):** **{m101['package_launching_unpinned_share_pct']}%** with the merged catalog "
        f"({m101['package_launching_servers_unpinned']:,} / {m101['package_launching_servers']:,}) and "
        f"**{m101_nc['package_launching_unpinned_share_pct']}%** without it "
        f"({m101_nc['package_launching_servers_unpinned']:,} / {m101_nc['package_launching_servers']:,}) of package- or image-launching servers "
        f"(`npx`/`uvx`/`docker` families) run unpinned or `@latest`/`:latest`."
    )
    lines.append(
        f"- **High/critical findings:** **{t['files_with_high_or_critical']:,}** files "
        f"(**{t['share_files_with_high_or_critical_pct']}%** of checked files; "
        f"**{t['share_files_with_servers_high_or_critical_pct']}%** of files with servers) had at least one `high` or `critical` finding "
        f"({t['files_with_critical']} with `critical`, {t['files_with_high']} with `high`)."
    )
    lines.append(
        f"- **Plain-text credentials (`MCP102`):** **{m102['files_with_plaintext_credential']:,}** files "
        f"(**{m102['share_of_files_checked_pct']}%** of checked files; **{m102['share_of_files_with_servers_pct']}%** of files with servers) "
        f"contained a flagged plain-text credential across {m102['servers_with_plaintext_credential']:,} servers. "
        f"Manual audit precision on `MCP102` rose to **{fmt_prec(acc['by_rule']['MCP102'])}** in `0.11.2` (up from `50.0% (10/20)` in `0.11.1`)."
    )
    lines.append(
        f"- **Look-alike packages (`MCP105`):** **2** distinct look-alike package names appeared across **3** server entries "
        f"(`playwright-mcp` and `stripe-mcp`); both exist on npm (and `playwright-mcp` on PyPI). A look-alike name is a typo risk, not evidence of malware."
    )
    lines.append(
        f"- **Accuracy audit:** Across a stratified random sample of **{acc['total_sampled']}** findings (`seed={SEED}`), "
        f"**{acc['total_tp']}/{acc['total_sampled']}** were true positives (**{acc['overall_precision_pct']}%** precision, up from `77.8% (49/63)` in `0.11.1`)."
    )
    lines.append("")

    # Version comparison table: 0.11.1 vs 0.11.2
    if r0111:
        cr = results["comparison_0_11_1_vs_0_11_2"]["by_rule"]
        ct = results["comparison_0_11_1_vs_0_11_2"]["totals"]
        lines.append("## Version Comparison: `mcpaudit 0.11.1` vs `0.11.2`")
        lines.append("")
        lines.append(
            "Re-run on the identical 2,847-file corpus after `0.11.2` tightened placeholder/dev-default filters in `MCP102`, `MCP103`, and `MCP104`:"
        )
        lines.append("")
        lines.append("| Rule | Findings (`0.11.1`) | Findings (`0.11.2`) | Files (`0.11.1`) | Files (`0.11.2`) | Precision (`0.11.1`) | Precision (`0.11.2`) |")
        lines.append("|---|---:|---:|---:|---:|---:|---:|")
        for r in ALL_RULES:
            row = cr[r]
            lines.append(
                f"| `{r}` | {row['findings_0_11_1']:,} | {row['findings_0_11_2']:,} | "
                f"{row['files_0_11_1']:,} | {row['files_0_11_2']:,} | "
                f"{fmt_prec(row['precision_0_11_1'])} | {fmt_prec(row['precision_0_11_2'])} |"
            )
        lines.append(
            f"| **Total** | **{ct['total_findings_0_11_1']:,}** | **{ct['total_findings_0_11_2']:,}** | "
            f"**{ct['files_high_or_critical_0_11_1']:,}** *(high/crit)* | **{ct['files_high_or_critical_0_11_2']:,}** *(high/crit)* | "
            f"**{fmt_prec(ct['overall_precision_0_11_1'])}** | **{fmt_prec(ct['overall_precision_0_11_2'])}** |"
        )
        lines.append("")

    # Table 1: Per client type
    lines.append("## 1. Files and Servers Checked by Client Type")
    lines.append("")
    lines.append("| Client Type | Files Checked | Parse Errors | Files w/ Servers | Servers Checked | Files w/ Any Finding | Files w/ High or Critical |")
    lines.append("|---|---:|---:|---:|---:|---:|---:|")
    for ctype, pc in results["by_client_type"].items():
        lines.append(
            f"| `{ctype}` | {pc['files_checked']:,} | {pc['files_parse_error']:,} | {pc['files_with_servers']:,} | "
            f"{pc['servers_checked']:,} | {pc['files_with_any_finding']:,} | {pc['files_with_high_or_critical']:,} |"
        )
    lines.append(
        f"| **Total** | **{t['files_checked']:,}** | **{t['files_parse_error']:,}** | **{t['files_with_servers']:,}** | "
        f"**{t['servers_checked']:,}** *(6,551 excl. catalog)* | **{t['files_with_any_finding']:,}** | **{t['files_with_high_or_critical']:,}** |"
    )
    lines.append("")

    # Table 2: Rule prevalence (with and without catalog for server share)
    lines.append("## 2. Rule Prevalence (`MCP101`–`MCP108`)")
    lines.append("")
    lines.append("| Rule | Description | Findings | Servers (w/ Catalog) | Share of Servers (w/ Catalog) | Servers (Excl. Catalog) | Share of Servers (Excl. Catalog) | Files Affected | Share of Files Checked |")
    lines.append("|---|---|---:|---:|---:|---:|---:|---:|---:|")
    for r in ALL_RULES:
        rs = results["by_rule"][r]
        rs_nc = wc["by_rule_server_shares"][r]
        lines.append(
            f"| `{r}` | {RULE_NAMES[r]} | {rs['findings']:,} | {rs['servers_affected']:,} | {rs['share_of_servers_pct']:.2f}% | "
            f"{rs_nc['servers_affected']:,} | {rs_nc['share_of_servers_pct']:.2f}% | "
            f"{rs['files_affected']:,} | {rs['share_of_files_checked_pct']:.2f}% |"
        )
    lines.append("")
    lines.append(
        f"Files with at least one `high` or `critical` finding: **{t['files_with_high_or_critical']:,} / {t['files_checked']:,}** "
        f"(**{t['share_files_with_high_or_critical_pct']}%** of all checked files; "
        f"**{t['share_files_with_servers_high_or_critical_pct']}%** of the {t['files_with_servers']:,} files containing servers). "
        f"Strictly `high`: {t['files_with_high']} files; `critical`: {t['files_with_critical']} files (6 files had both)."
    )
    lines.append("")

    # Section 3: MCP101 (with and without catalog)
    lines.append("## 3. `MCP101` — Unpinned Packages and Images (With and Without Merged Catalog)")
    lines.append("")
    lines.append("### With Merged Catalog (All 2,846 Checked Files / 8,272 Servers)")
    lines.append("")
    lines.append("| Ecosystem | Package/Image Specs | Pinned | Unpinned / Mutable | No Version/Tag | `@latest` / `:latest` | Other Range | Unpinned Share |")
    lines.append("|---|---:|---:|---:|---:|---:|---:|---:|")
    for eco, label in [("npm", "npm (`npx`/`bunx`/`pnpm dlx`/etc.)"), ("pypi", "PyPI (`uvx`/`uv tool run`/`pipx run`)"), ("docker", "Docker / Podman (`docker run`)")]:
        es = m101["by_ecosystem"][eco]
        lines.append(
            f"| {label} | {es['specs']:,} | {es['pinned']:,} | {es['unpinned']:,} | "
            f"{es['no_version']:,} | {es['latest_tag']:,} | {es['other_unpinned']:,} | **{es['unpinned_share_pct']:.2f}%** |"
        )
    lines.append(
        f"| **All package-launching servers** | **{m101['package_launching_servers']:,}** *(servers)* | "
        f"**{m101['package_launching_servers'] - m101['package_launching_servers_unpinned']:,}** | "
        f"**{m101['package_launching_servers_unpinned']:,}** | — | — | — | **{m101['package_launching_unpinned_share_pct']:.2f}%** |"
    )
    lines.append("")
    lines.append("### Without Merged Catalog (2,845 Files / 6,551 Servers)")
    lines.append("")
    lines.append("| Ecosystem | Package/Image Specs | Pinned | Unpinned / Mutable | No Version/Tag | `@latest` / `:latest` | Other Range | Unpinned Share |")
    lines.append("|---|---:|---:|---:|---:|---:|---:|---:|")
    for eco, label in [("npm", "npm (`npx`/`bunx`/`pnpm dlx`/etc.)"), ("pypi", "PyPI (`uvx`/`uv tool run`/`pipx run`)"), ("docker", "Docker / Podman (`docker run`)")]:
        es = m101_nc["by_ecosystem"][eco]
        lines.append(
            f"| {label} | {es['specs']:,} | {es['pinned']:,} | {es['unpinned']:,} | "
            f"{es['no_version']:,} | {es['latest_tag']:,} | {es['other_unpinned']:,} | **{es['unpinned_share_pct']:.2f}%** |"
        )
    lines.append(
        f"| **All package-launching servers** | **{m101_nc['package_launching_servers']:,}** *(servers)* | "
        f"**{m101_nc['package_launching_servers'] - m101_nc['package_launching_servers_unpinned']:,}** | "
        f"**{m101_nc['package_launching_servers_unpinned']:,}** | — | — | — | **{m101_nc['package_launching_unpinned_share_pct']:.2f}%** |"
    )
    lines.append("")
    lines.append("### Top 20 Unpinned Packages (With vs Without Merged Catalog)")
    lines.append("")
    lines.append("| Rank | Package (With Catalog) | Eco | Servers | Files | Package (Without Catalog) | Eco | Servers | Files |")
    lines.append("|---:|---|---|---:|---:|---|---|---:|---:|")
    for idx in range(20):
        a = m101["top_20_unpinned_packages"][idx]
        b = m101_nc["top_20_unpinned_packages"][idx]
        lines.append(
            f"| {idx + 1} | `{a['package']}` | {a['ecosystem']} | {a['servers']:,} | {a['files']:,} | "
            f"`{b['package']}` | {b['ecosystem']} | {b['servers']:,} | {b['files']:,} |"
        )
    lines.append("")

    # Section 4: MCP102
    lines.append("## 4. `MCP102` — Plain-Text Credentials (Totals Only)")
    lines.append("")
    lines.append(
        f"**{m102['files_with_plaintext_credential']:,}** unique files contained at least one flagged plain-text credential "
        f"({m102['total_findings']:,} server-level findings). No credential values or repository names are recorded."
    )
    lines.append("")
    lines.append("| Token Type | Files | Hits |")
    lines.append("|---|---:|---:|")
    for row in m102["by_token_type"]:
        lines.append(f"| {row['token_type']} | {row['files']:,} | {row['hits']:,} |")
    lines.append("")

    # Section 5: MCP105 (NO publisher names or emails!)
    lines.append("## 5. `MCP105` — Look-Alike Package Names (Registry Metadata Only)")
    lines.append("")
    lines.append("A look-alike name is a typo risk, not evidence of malware.")
    lines.append("")
    lines.append("| Look-Alike Package | Official Package | Servers | Files | Exists on npm/PyPI | First Publish Date (UTC) | Weekly Downloads |")
    lines.append("|---|---|---:|---:|---|---|---:|")
    for item in m105:
        npm = item["npm"]
        pypi = item["pypi"]
        reg_parts, date_parts, dl_parts = [], [], []
        if npm.get("exists"):
            reg_parts.append("npm")
            date_parts.append("npm: " + (npm.get("first_publish_date") or "unknown")[:10])
            dl_parts.append(f"npm: {npm['weekly_downloads']:,}" if npm.get("weekly_downloads") is not None else "npm: n/a")
        if pypi.get("exists"):
            reg_parts.append("PyPI")
            date_parts.append("PyPI: " + (pypi.get("first_publish_date") or "unknown")[:10])
            dl_parts.append(f"PyPI: {pypi['weekly_downloads']:,}" if pypi.get("weekly_downloads") is not None else "PyPI: n/a")
        lines.append(
            f"| `{item['lookalike_package']}` | `{item['official_package']}` | {item['servers_count']} | {item['files_count']} | "
            f"{', '.join(reg_parts) or 'No'} | {'; '.join(date_parts) or '—'} | {'; '.join(dl_parts) or '—'} |"
        )
    lines.append("")

    # Section 6: Top 20 most-configured servers (with vs without catalog)
    lines.append("## 6. Top 20 Most-Configured Servers (With vs Without Merged Catalog)")
    lines.append("")
    lines.append("### By Package / Image Name")
    lines.append("")
    lines.append("| Rank | Package (With Catalog) | Servers | Files | Package (Without Catalog) | Servers | Files |")
    lines.append("|---:|---|---:|---:|---|---:|---:|")
    for idx in range(20):
        a = results["top_20_configured_packages"][idx]
        b = wc["top_20_configured_packages"][idx]
        lines.append(
            f"| {idx + 1} | `{a['package']}` | {a['servers']:,} | {a['files']:,} | "
            f"`{b['package']}` | {b['servers']:,} | {b['files']:,} |"
        )
    lines.append("")
    lines.append("### By Configured Server Key Name")
    lines.append("")
    lines.append("| Rank | Server Key (With Catalog) | Servers | Files | Server Key (Without Catalog) | Servers | Files |")
    lines.append("|---:|---|---:|---:|---|---:|---:|")
    for idx in range(20):
        a = results["top_20_configured_server_names"][idx]
        b = wc["top_20_configured_server_names"][idx]
        lines.append(
            f"| {idx + 1} | `{a['server_name']}` | {a['servers']:,} | {a['files']:,} | "
            f"`{b['server_name']}` | {b['servers']:,} | {b['files']:,} |"
        )
    lines.append("")

    # Section 7: Accuracy check
    lines.append("## 7. Stratified Accuracy Audit (63 Sampled Findings)")
    lines.append("")
    lines.append(
        f"**{acc['total_sampled']}** findings were sampled deterministically (`seed={SEED}`): **20** from `MCP102`, "
        f"**all {acc['by_rule']['MCP105']['sampled']}** from `MCP105`, and **8** each from `MCP101`, `MCP103`, `MCP104`, `MCP107`, and `MCP108` "
        f"(`MCP106` had 0 findings). `MCP102` values were never printed or recorded, audited via redacted structural metadata only. "
        f"Per-finding verdicts are in `labels.csv`."
    )
    lines.append("")
    lines.append("| Rule | Sampled (n) | True Positives | False Positives | Precision |")
    lines.append("|---|---:|---:|---:|---:|")
    for rule, st in acc["by_rule"].items():
        lines.append(f"| `{rule}` | {st['sampled']} | {st['tp']} | {st['fp']} | **{fmt_prec(st)}** |")
    lines.append(
        f"| **Total (Stratified)** | **{acc['total_sampled']}** | **{acc['total_tp']}** | **{acc['total_fp']}** | **{acc['overall_precision_pct']:.1f}% ({acc['total_tp']}/{acc['total_sampled']})** |"
    )
    lines.append("")

    (OUT / "summary.md").write_text("\n".join(lines), encoding="utf-8")

    # Write out/METHOD.md
    cs = json.loads((OUT / "collection_stats.json").read_text(encoding="utf-8"))
    mlines: list[str] = []
    mlines.append("# Methodology (`METHOD.md`)")
    mlines.append("")
    mlines.append("## 1. Tooling and Environment")
    mlines.append("")
    mlines.append("- **Scanner:** `pyhroff-mcpaudit==0.11.2` installed via `pipx` (re-run on the identical 2,847-file raw corpus originally audited on `0.11.0` and `0.11.1`).")
    mlines.append(f"- **Collection window (UTC):** `{cs['started_at_utc']}` to `{cs['finished_at_utc']}`.")
    mlines.append("- **Data handling:** Raw configuration files remain strictly local and gitignored; they are never committed, pushed, or published because some contain real credentials. No credentials were printed, tested, or used; no publisher names, emails, repository names, or file paths are published; and no repository owners were contacted. npm and PyPI were queried only for public metadata about the look-alike package names (`MCP105`).")
    mlines.append("")
    mlines.append("## 2. GitHub Code Search Queries")
    mlines.append("")
    mlines.append("Authenticated GitHub REST Code Search (`/search/code`, `per_page=100`, >=6.5s pacing between search calls) was run across 7 client config patterns, each split into 4 byte-size buckets (`size:<200`, `size:200..500`, `size:500..1000`, `size:>1000`) to work around GitHub's 1,000-result-per-query cap. Forks were excluded.")
    mlines.append("")
    mlines.append("| Client Type | Base Query | Size Buckets | Unique Files Collected |")
    mlines.append("|---|---|---|---:|")
    q_map = [
        ("claude_code", "`filename:.mcp.json`"),
        ("cursor", "`path:.cursor filename:mcp.json`"),
        ("vscode", "`path:.vscode filename:mcp.json`"),
        ("claude_desktop", "`filename:claude_desktop_config.json`"),
        ("mcp_config", "`filename:mcp_config.json`"),
        ("cline", "`filename:cline_mcp_settings.json`"),
        ("gemini_cli", "`path:.gemini filename:settings.json`"),
    ]
    for ctype, qstr in q_map:
        cnt = cs["unique_files_by_client"].get(ctype, 0)
        mlines.append(f"| `{ctype}` | {qstr} | `<200`, `200..500`, `500..1000`, `>1000` | {cnt:,} |")
    mlines.append("")
    mlines.append("Pass 1 fetched page 1 (up to 100 items) of all 28 `(client_type, size_bucket)` queries (2,719 unique `(repo, path)` candidates). Pass 2 fetched page 2 of the first 3 `size:<200` buckets (`claude_code`, `cursor`, `vscode`) to reach 3,019 candidates before content deduplication.")
    mlines.append("")
    mlines.append("## 3. Pipeline Counts at Each Step (`mcpaudit 0.11.2`)")
    mlines.append("")
    mlines.append("| Stage | Count | Notes |")
    mlines.append("|---|---:|---|")
    mlines.append(f"| Raw search result items returned | {cs['total_search_items']:,} | Across 31 `/search/code` requests |")
    mlines.append(f"| Forks skipped | {cs['forks_skipped']:,} | GitHub code search excludes forks by default |")
    mlines.append(f"| Unique `(repo, path)` candidates | {cs['unique_repo_paths']:,} | Deduplicated by `(owner/repo, path)` |")
    mlines.append(f"| Download failures / empty files | {cs['download_failed'] + cs['empty_files']:,} | Fetched at the default-branch commit SHA |")
    mlines.append(f"| Exact content duplicates removed | {cs['duplicate_content_skipped']:,} | SHA-256 hash of raw file bytes (first occurrence retained) |")
    mlines.append(f"| **Unique files saved locally** | **{cs['unique_files_saved']:,}** | Raw files kept local only; not published |")
    mlines.append(f"| Files triggering `mcpaudit` CLI errors | {t['cli_crash_files']:,} | 1 usage error (`rc=2`) on a file whose relative path contains a literal `~` segment expanded by the CLI path handler (persisted after adding `--`) |")
    mlines.append(f"| **Files scanned by `mcpaudit config`** | **{t['files_checked']:,}** | Run in 57 batches of 50 files with `--` before paths and per-file retry |")
    mlines.append(f"| Files with JSON/JSONC parse errors | {t['files_parse_error']:,} | Reported in `mcpaudit` output `files[].error` |")
    mlines.append(f"| Files containing >=1 MCP server | {t['files_with_servers']:,} | Non-empty server tables (`mcpServers`, `servers`, `mcp.servers`, `projects.*.mcpServers`) |")
    mlines.append(f"| **Total MCP servers audited** | **{t['servers_checked']:,}** | **{t['servers_checked_without_catalog']:,}** excluding 1 merged catalog file with 1,721 server entries |")
    mlines.append(f"| **Total findings** | **{t['total_findings']:,}** | {t['findings_by_severity']['critical']} critical, {t['findings_by_severity']['high']} high, {t['findings_by_severity']['medium']} medium, {t['findings_by_severity']['low']} low |")
    mlines.append("")
    mlines.append("## 4. Deduplication Rule & Catalog Sensitivity")
    mlines.append("")
    mlines.append("1. Search hits were deduplicated by `(repository_full_name, file_path)`.")
    mlines.append("2. Downloaded raw files were deduplicated by **SHA-256 hash of raw bytes** (`hashlib.sha256(raw).hexdigest()`), retaining the first occurrence.")
    mlines.append("3. One collected file is a merged catalog containing 1,721 server entries (20.8% of all 8,272 servers). To prevent that single file from skewing server-level percentages or top-package rankings, `results.json` and `summary.md` report all server-level and `MCP101` metrics both **with** and **without** that catalog file (identified purely by having `>=500` servers in a single file).")
    mlines.append("")
    mlines.append("## 5. Accuracy Audit Procedure")
    mlines.append("")
    mlines.append(f"- **Random seed:** `{SEED}` (`random.Random({SEED})` in `scripts/sample_audit.py`), chosen before running `mcpaudit 0.11.2`.")
    mlines.append(f"- **Stratified quotas:** 20 `MCP102` findings, all {acc['by_rule']['MCP105']['sampled']} `MCP105` findings, and 8 findings each from `MCP101`, `MCP103`, `MCP104`, `MCP107`, and `MCP108` (`MCP106` had 0 findings; total `n=63`).")
    mlines.append("- **Credential safety:** For `MCP102`, raw credential values were never printed or recorded. Each finding was audited from redacted structural metadata (value length, Shannon entropy, character classes, UUID/JWT/known-prefix flags, SOPS `ENC[...]` flag, placeholder/dummy-word flags, localhost URL flag).")
    mlines.append("- **Published labels:** `labels.csv` contains only `id, rule, severity, verdict, reason` (no repository names, file paths, server names, or credential values).")
    mlines.append("")
    mlines.append("## 6. Limitations and Threats to Validity")
    mlines.append("")
    mlines.append("1. **GitHub code search ranking and capping:** GitHub `/search/code` caps results at 1,000 per query and ranks by internal relevance rather than uniform random sampling.")
    mlines.append("2. **Default branch and public repositories only:** Private repos, non-default branches, and local-only configs are excluded.")
    mlines.append("3. **Templates, examples, catalogs, and encrypted files:** Public repos frequently commit `.example`, `.template`, backup files, test fixtures, merged catalogs, and SOPS-encrypted `.enc` configs. `0.11.2` eliminated single-case placeholders, localhost/template URLs, and stand-in home paths, raising overall stratified precision from 77.8% to 93.7%; the remaining `MCP102` FPs in the sample were one SOPS `ENC[...]` ciphertext and three dummy-word strings containing digits or symbols.")
    mlines.append("4. **Git-repository severity elevation:** Because all downloaded files originate from public GitHub repositories and were scanned inside a local git workspace, `mcpaudit` classifies all `MCP102` findings as `critical`.")
    mlines.append("5. **Static analysis scope:** `mcpaudit config` does not start servers, verify whether flagged credentials are active, or observe network-layer encryption (such as Tailscale/WireGuard tunnels).")
    mlines.append("6. **Registry metadata point-in-time:** `MCP105` npm and PyPI lookups reflect registry state on `2026-12-08`.")
    mlines.append('7. **Filters tuned on this corpus:** The `0.11.2` placeholder and dev-default filters were designed from the `0.11.1` false positives in this same corpus. The fresh sample (new seed) measures the new findings, but the gain is likely smaller on configs the filters were not designed from.')
    mlines.append('8. **Precision only, small samples:** The audit labels reported findings, so it measures precision, not recall. The findings `0.11.2` stopped reporting (82 `MCP102`, 2 `MCP103`, 5 `MCP104`) were not labelled, so some real credentials may have been dropped. With 8 findings per rule, 8/8 has a 95% Wilson interval of 67.6% to 100%; `MCP102` at 16/20 is 58.4% to 91.9%. The stratified total (59/63) weights each rule by its sample quota, not by how often it fires, so it is not the precision of a typical report.')
    mlines.append("")

    (OUT / "METHOD.md").write_text("\n".join(mlines), encoding="utf-8")

    # Update out/README.md
    readme = """# MCP Client Config Study (`mcpaudit 0.11.2`)

This folder contains the cleaned aggregate results, accuracy audit labels, methodology, and collection/analysis scripts for a study of **2,847 unique public MCP client configuration files** collected from GitHub and audited with [`mcpaudit` 0.11.2](https://github.com/Pyhroff/mcpaudit).

## Contents

- `summary.md` — Aggregate findings, `0.11.1` vs `0.11.2` comparison table, rule prevalence (`MCP101`–`MCP108`), `MCP101` rates and top packages reported both with and without the 1,721-server merged catalog file, `MCP105` registry metadata, and stratified audit precision.
- `results.json` — Machine-readable aggregate counts, with/without-catalog breakdowns, `MCP105` npm/PyPI lookups, and accuracy audit results.
- `labels.csv` — Manual true-positive / false-positive audit of 63 stratified findings (`id, rule, severity, verdict, reason` only).
- `METHOD.md` — Exact GitHub code search queries, pipeline counts, deduplication rules, random seed (`20261208112`), and study limitations.
- `scripts/` — Reproducible collection, batch audit, analysis, sampling, and report-generation scripts (`collect.py`, `run_audit.py`, `analyze.py`, `sample_audit.py`, `write_outputs.py`).

## Privacy & Raw Data

Raw configuration files (`raw/`) and the file index (`index.csv`) are **not published** because some public configuration files in the corpus contain real plain-text credentials. No credential values, masked secret prefixes, publisher names, emails, repository names, or file paths are published anywhere in this folder.
"""
    (OUT / "README.md").write_text(readme, encoding="utf-8")
    print("Wrote out/labels.csv, out/results.json, out/summary.md, out/METHOD.md, out/README.md")


if __name__ == "__main__":
    main()
