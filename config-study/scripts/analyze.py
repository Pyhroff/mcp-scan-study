"""Analyze mcpaudit 0.11.0 batch results and produce mcp-study/out/results.json.

Strict privacy rules:
- NEVER write or print any credential value, masked prefix, or repo name for MCP102.
- MCP105 lookups are read-only metadata queries (list only, report nothing).
"""
from __future__ import annotations

import csv
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter, defaultdict
from pathlib import Path

from mcpaudit.config import ConfigError, load_config, package_specs

BASE = Path(__file__).resolve().parent
RAW = BASE / "raw"
OUT = BASE / "out"

ALL_RULES = [f"MCP10{i}" for i in range(1, 9)]


def http_get_json(url: str, timeout: int = 15) -> dict | None:
    req = urllib.request.Request(url, headers={"User-Agent": "mcpaudit-study-analyzer/0.11.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        return None
    except Exception:
        return None


def lookup_npm(pkg: str) -> dict:
    encoded = urllib.parse.quote(pkg, safe="")
    meta = http_get_json(f"https://registry.npmjs.org/{encoded}")
    if not meta or meta.get("error"):
        return {"exists": False}
    time_map = meta.get("time") or {}
    first_publish = time_map.get("created")
    if not first_publish:
        # fallback to earliest version timestamp
        ver_times = [v for k, v in time_map.items() if k not in ("created", "modified") and isinstance(v, str)]
        first_publish = min(ver_times) if ver_times else None
    latest_ver = (meta.get("dist-tags") or {}).get("latest")
    dl = http_get_json(f"https://api.npmjs.org/downloads/point/last-week/{encoded}")
    weekly_downloads = dl.get("downloads") if isinstance(dl, dict) else None

    return {
        "exists": True,
        "registry": "npm",
        "latest_version": latest_ver,
        "first_publish_date": first_publish,
        "weekly_downloads": weekly_downloads,
        "description": (meta.get("description") or "")[:160],
    }


def lookup_pypi(pkg: str) -> dict:
    # Scoped npm names cannot exist on PyPI
    if pkg.startswith("@"):
        return {"exists": False}
    encoded = urllib.parse.quote(pkg, safe="")
    meta = http_get_json(f"https://pypi.org/pypi/{encoded}/json")
    if not meta:
        return {"exists": False}
    info = meta.get("info") or {}
    releases = meta.get("releases") or {}
    all_times = []
    for files in releases.values():
        for f in files or []:
            t = f.get("upload_time_iso_8601") or f.get("upload_time")
            if t:
                all_times.append(t)
    first_publish = min(all_times) if all_times else None
    dl = http_get_json(f"https://pypistats.org/api/packages/{encoded.lower()}/recent")
    weekly_downloads = (dl.get("data") or {}).get("last_week") if isinstance(dl, dict) else None
    return {
        "exists": True,
        "registry": "pypi",
        "latest_version": info.get("version"),
        "first_publish_date": first_publish,
        "weekly_downloads": weekly_downloads,
        "description": (info.get("summary") or "")[:160],
    }


def parse_mcp102_kinds(detail: str) -> list[str]:
    """Extract ONLY token-type labels from MCP102 detail string. Never extract values."""
    # Format: "<where>: <kind> <masked>; <where2>: <kind2> <masked2>. Anything that can read..."
    prefix = detail.split(". Anything that can read", 1)[0]
    kinds: list[str] = []
    for part in prefix.split("; "):
        # part is "<where>: <kind> <masked>"
        if ": " not in part:
            continue
        rhs = part.split(": ", 1)[1]
        # Strip trailing mask like "<prefix>… (40 chars)" or "… (12 chars)"
        kind = re.sub(r"\s+\S*…\s*\(\d+\s+chars\)\s*$", "", rhs).strip()
        if not kind:
            kind = "credential"
        # Normalize URL parameter names into one clean bucket
        if kind.endswith("URL parameter"):
            kind = "URL secret query parameter"
        kinds.append(kind)
    return kinds or ["credential"]


def main() -> None:
    index_rows = list(csv.DictReader((OUT / "index.csv").open("r", encoding="utf-8")))
    # Map resolved absolute path -> index metadata
    path_to_meta: dict[str, dict] = {}
    for r in index_rows:
        p = str((RAW / r["local_relpath"]).resolve()).lower()
        path_to_meta[p] = r

    merged = json.loads((OUT / "merged_report.json").read_text(encoding="utf-8"))
    files_list = merged["files"]
    findings_list = merged["findings"]

    # Map normalized file path -> file info
    file_client_type: dict[str, str] = {}
    file_servers_count: dict[str, int] = {}
    file_has_error: dict[str, bool] = {}

    per_client: dict[str, dict] = defaultdict(
        lambda: {
            "files_checked": 0,
            "files_parse_error": 0,
            "files_with_servers": 0,
            "servers_checked": 0,
            "files_with_any_finding": 0,
            "files_with_high_or_critical": 0,
            "files_with_high": 0,
            "files_with_critical": 0,
        }
    )

    for fobj in files_list:
        p_norm = str(Path(fobj["path"]).resolve()).lower()
        meta = path_to_meta.get(p_norm)
        ctype = meta["client_type"] if meta else fobj.get("client", "unknown")
        file_client_type[p_norm] = ctype
        err = bool(fobj.get("error"))
        srvs = fobj.get("servers") or []
        file_has_error[p_norm] = err
        file_servers_count[p_norm] = len(srvs)

        pc = per_client[ctype]
        pc["files_checked"] += 1
        if err:
            pc["files_parse_error"] += 1
        if len(srvs) > 0:
            pc["files_with_servers"] += 1
        pc["servers_checked"] += len(srvs)

    total_files_checked = len(files_list)
    total_files_parse_error = sum(1 for v in file_has_error.values() if v)
    total_files_with_servers = sum(1 for v in file_servers_count.values() if v > 0)
    total_servers_checked = sum(file_servers_count.values())

    # Aggregate findings
    files_any_finding: set[str] = set()
    files_high_or_crit: set[str] = set()
    files_high_only: set[str] = set()
    files_crit: set[str] = set()

    rule_finding_counts: Counter = Counter()
    rule_servers: dict[str, set[tuple[str, str]]] = defaultdict(set)
    rule_files: dict[str, set[str]] = defaultdict(set)
    rule_severities: dict[str, Counter] = defaultdict(Counter)

    # MCP102: token type -> set of files (never storing repo names or values)
    mcp102_files_by_type: dict[str, set[str]] = defaultdict(set)
    mcp102_hits_by_type: Counter = Counter()

    # MCP105: (lookalike_pkg, official_pkg) -> files/servers
    mcp105_pairs: dict[tuple[str, str], dict] = {}

    for fd in findings_list:
        p_norm = str(Path(fd["file"]).resolve()).lower()
        rule = fd.get("rule", "")
        sev = (fd.get("severity") or "").lower()
        srv = fd.get("server") or ""

        files_any_finding.add(p_norm)
        if sev in ("high", "critical"):
            files_high_or_crit.add(p_norm)
        if sev == "high":
            files_high_only.add(p_norm)
        if sev == "critical":
            files_crit.add(p_norm)

        rule_finding_counts[rule] += 1
        rule_servers[rule].add((p_norm, srv))
        rule_files[rule].add(p_norm)
        rule_severities[rule][sev] += 1

        if rule == "MCP102":
            kinds = parse_mcp102_kinds(fd.get("detail", ""))
            for k in kinds:
                mcp102_hits_by_type[k] += 1
                mcp102_files_by_type[k].add(p_norm)

        if rule == "MCP105":
            det = fd.get("detail", "")
            m = re.search(r"Launches '([^']+)',.*?official '([^']+)'", det)
            if m:
                la_pkg, off_pkg = m.group(1), m.group(2)
            else:
                la_pkg, off_pkg = fd.get("server", "unknown"), "unknown"
            key = (la_pkg, off_pkg)
            if key not in mcp105_pairs:
                mcp105_pairs[key] = {"lookalike": la_pkg, "official": off_pkg, "files": set(), "servers": 0}
            mcp105_pairs[key]["files"].add(p_norm)
            mcp105_pairs[key]["servers"] += 1

    # Update per-client finding stats
    for p_norm in files_any_finding:
        ctype = file_client_type.get(p_norm, "unknown")
        per_client[ctype]["files_with_any_finding"] += 1
    for p_norm in files_high_or_crit:
        ctype = file_client_type.get(p_norm, "unknown")
        per_client[ctype]["files_with_high_or_critical"] += 1
    for p_norm in files_high_only:
        ctype = file_client_type.get(p_norm, "unknown")
        per_client[ctype]["files_with_high"] += 1
    for p_norm in files_crit:
        ctype = file_client_type.get(p_norm, "unknown")
        per_client[ctype]["files_with_critical"] += 1

    # Identify the single outlier merged catalog file (>=500 servers in one file) without naming its repo
    catalog_paths = {
        str(Path(fobj["path"]).resolve()).lower()
        for fobj in files_list
        if len(fobj.get("servers") or []) >= 500
    }

    def compute_server_metrics(exclude_paths: set[str]) -> dict:
        eco_stats = {
            "npm": {"servers": 0, "specs": 0, "pinned": 0, "unpinned": 0, "no_version": 0, "latest_tag": 0, "other_unpinned": 0},
            "pypi": {"servers": 0, "specs": 0, "pinned": 0, "unpinned": 0, "no_version": 0, "latest_tag": 0, "other_unpinned": 0},
            "docker": {"servers": 0, "specs": 0, "pinned": 0, "unpinned": 0, "no_version": 0, "latest_tag": 0, "other_unpinned": 0},
        }
        runner_counts: Counter = Counter()
        unpinned_pkg_servers: Counter = Counter()
        unpinned_pkg_files: dict[str, set[str]] = defaultdict(set)
        unpinned_pkg_eco: dict[str, str] = {}
        configured_pkg_servers: Counter = Counter()
        configured_pkg_files: dict[str, set[str]] = defaultdict(set)
        configured_name_servers: Counter = Counter()
        configured_name_files: dict[str, set[str]] = defaultdict(set)

        servers_total = 0
        servers_with_pkg_spec = 0
        servers_with_unpinned_spec = 0
        servers_with_remote_url = 0

        for fobj in files_list:
            p = Path(fobj["path"])
            p_norm = str(p.resolve()).lower()
            if p_norm in exclude_paths:
                continue
            servers_total += len(fobj.get("servers") or [])
            if fobj.get("error"):
                continue
            try:
                entries = load_config(p, client=fobj.get("client", "MCP config"))
            except ConfigError:
                continue
            for e in entries:
                norm_name = e.name.strip().lower()
                if norm_name:
                    configured_name_servers[norm_name] += 1
                    configured_name_files[norm_name].add(p_norm)
                if e.url:
                    servers_with_remote_url += 1
                specs = package_specs(e)
                if not specs:
                    continue
                servers_with_pkg_spec += 1
                ecos_seen_for_server: set[str] = set()
                any_unpinned = False
                for s in specs:
                    runner_counts[s.runner] += 1
                    st = eco_stats[s.ecosystem]
                    st["specs"] += 1
                    if s.ecosystem not in ecos_seen_for_server:
                        st["servers"] += 1
                        ecos_seen_for_server.add(s.ecosystem)
                    configured_pkg_servers[s.name] += 1
                    configured_pkg_files[s.name].add(p_norm)
                    if s.pinned:
                        st["pinned"] += 1
                    else:
                        any_unpinned = True
                        st["unpinned"] += 1
                        if not s.version:
                            st["no_version"] += 1
                        elif s.version.lower() == "latest":
                            st["latest_tag"] += 1
                        else:
                            st["other_unpinned"] += 1
                        unpinned_pkg_servers[s.name] += 1
                        unpinned_pkg_files[s.name].add(p_norm)
                        unpinned_pkg_eco[s.name] = s.ecosystem
                if any_unpinned:
                    servers_with_unpinned_spec += 1

        # Per-rule server shares on this subset
        sub_rule_servers: dict[str, set[tuple[str, str]]] = defaultdict(set)
        sub_rule_findings: Counter = Counter()
        for fd in findings_list:
            p_norm = str(Path(fd["file"]).resolve()).lower()
            if p_norm in exclude_paths:
                continue
            r = fd.get("rule", "")
            sub_rule_findings[r] += 1
            sub_rule_servers[r].add((p_norm, fd.get("server") or ""))

        by_rule_sub = {}
        for r in ALL_RULES:
            sn = len(sub_rule_servers[r])
            by_rule_sub[r] = {
                "findings": sub_rule_findings[r],
                "servers_affected": sn,
                "share_of_servers_pct": round(100.0 * sn / servers_total, 2) if servers_total else 0.0,
            }

        mcp101_ecosystems = {}
        for eco, st in eco_stats.items():
            total_specs = st["specs"]
            mcp101_ecosystems[eco] = {
                **st,
                "unpinned_share_pct": round(100.0 * st["unpinned"] / total_specs, 2) if total_specs else 0.0,
            }

        return {
            "servers_checked": servers_total,
            "servers_with_remote_url": servers_with_remote_url,
            "by_rule_server_shares": by_rule_sub,
            "mcp101": {
                "package_launching_servers": servers_with_pkg_spec,
                "package_launching_servers_unpinned": servers_with_unpinned_spec,
                "package_launching_unpinned_share_pct": round(
                    100.0 * servers_with_unpinned_spec / servers_with_pkg_spec, 2
                )
                if servers_with_pkg_spec
                else 0.0,
                "by_ecosystem": mcp101_ecosystems,
                "by_runner": dict(runner_counts.most_common()),
                "top_20_unpinned_packages": [
                    {
                        "package": pkg,
                        "ecosystem": unpinned_pkg_eco.get(pkg, "unknown"),
                        "servers": cnt,
                        "files": len(unpinned_pkg_files[pkg]),
                    }
                    for pkg, cnt in unpinned_pkg_servers.most_common(20)
                ],
            },
            "top_20_configured_packages": [
                {"package": pkg, "servers": cnt, "files": len(configured_pkg_files[pkg])}
                for pkg, cnt in configured_pkg_servers.most_common(20)
            ],
            "top_20_configured_server_names": [
                {"server_name": name, "servers": cnt, "files": len(configured_name_files[name])}
                for name, cnt in configured_name_servers.most_common(20)
            ],
        }

    with_cat = compute_server_metrics(set())
    without_cat = compute_server_metrics(catalog_paths)
    servers_with_remote_url = with_cat["servers_with_remote_url"]

    # Look up MCP105 look-alike packages on npm and PyPI (list only, report nothing)
    mcp105_results = []
    for (la_pkg, off_pkg), info in sorted(mcp105_pairs.items(), key=lambda x: -x[1]["servers"]):
        npm_info = lookup_npm(la_pkg)
        pypi_info = lookup_pypi(la_pkg)
        mcp105_results.append(
            {
                "lookalike_package": la_pkg,
                "official_package": off_pkg,
                "servers_count": info["servers"],
                "files_count": len(info["files"]),
                "npm": npm_info,
                "pypi": pypi_info,
            }
        )

    # Assemble rules summary
    rules_summary = {}
    for r in ALL_RULES:
        srvs_n = len(rule_servers[r])
        files_n = len(rule_files[r])
        rules_summary[r] = {
            "findings": rule_finding_counts[r],
            "servers_affected": srvs_n,
            "share_of_servers_pct": round(100.0 * srvs_n / total_servers_checked, 2) if total_servers_checked else 0.0,
            "files_affected": files_n,
            "share_of_files_checked_pct": round(100.0 * files_n / total_files_checked, 2) if total_files_checked else 0.0,
            "share_of_files_with_servers_pct": round(100.0 * files_n / total_files_with_servers, 2) if total_files_with_servers else 0.0,
            "severities": dict(rule_severities[r]),
        }

    # Assemble MCP102 by token type (NO values, NO repo names)
    mcp102_by_type = []
    for kind, fset in sorted(mcp102_files_by_type.items(), key=lambda x: (-len(x[1]), -mcp102_hits_by_type[x[0]])):
        mcp102_by_type.append(
            {
                "token_type": kind,
                "files": len(fset),
                "hits": mcp102_hits_by_type[kind],
            }
        )

    collection_stats = json.loads((OUT / "collection_stats.json").read_text(encoding="utf-8"))

    results = {
        "mcpaudit_version": merged.get("version", "0.11.2"),
        "collection_started_utc": collection_stats["started_at_utc"],
        "collection_finished_utc": collection_stats["finished_at_utc"],
        "totals": {
            "unique_files_collected": collection_stats["unique_files_saved"],
            "cli_crash_files": len(merged.get("cli_crash_files", [])),
            "files_checked": total_files_checked,
            "files_parse_error": total_files_parse_error,
            "files_with_servers": total_files_with_servers,
            "servers_checked": total_servers_checked,
            "servers_checked_without_catalog": without_cat["servers_checked"],
            "catalog_files_excluded_count": len(catalog_paths),
            "servers_with_remote_url": servers_with_remote_url,
            "total_findings": len(findings_list),
            "findings_by_severity": merged["summary"],
            "files_with_any_finding": len(files_any_finding),
            "share_files_with_any_finding_pct": round(100.0 * len(files_any_finding) / total_files_checked, 2),
            "files_with_high_or_critical": len(files_high_or_crit),
            "share_files_with_high_or_critical_pct": round(100.0 * len(files_high_or_crit) / total_files_checked, 2),
            "share_files_with_servers_high_or_critical_pct": round(100.0 * len(files_high_or_crit) / total_files_with_servers, 2),
            "files_with_high": len(files_high_only),
            "files_with_critical": len(files_crit),
        },
        "by_client_type": dict(sorted(per_client.items())),
        "by_rule": rules_summary,
        "mcp101": with_cat["mcp101"],
        "mcp102": {
            "files_with_plaintext_credential": len(rule_files["MCP102"]),
            "share_of_files_checked_pct": round(100.0 * len(rule_files["MCP102"]) / total_files_checked, 2),
            "share_of_files_with_servers_pct": round(100.0 * len(rule_files["MCP102"]) / total_files_with_servers, 2),
            "servers_with_plaintext_credential": len(rule_servers["MCP102"]),
            "total_findings": rule_finding_counts["MCP102"],
            "by_token_type": mcp102_by_type,
        },
        "mcp105": mcp105_results,
        "top_20_configured_packages": with_cat["top_20_configured_packages"],
        "top_20_configured_server_names": with_cat["top_20_configured_server_names"],
        "without_catalog": without_cat,
    }

    out_path = OUT / "results.json"
    out_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(f"Wrote {out_path}")
    print("Totals:", json.dumps(results["totals"], indent=2))
    print("MCP101 WITH catalog:", results["mcp101"]["package_launching_unpinned_share_pct"], "%",
          {k: v["unpinned_share_pct"] for k, v in results["mcp101"]["by_ecosystem"].items()})
    print("MCP101 WITHOUT catalog:", results["without_catalog"]["mcp101"]["package_launching_unpinned_share_pct"], "%",
          {k: v["unpinned_share_pct"] for k, v in results["without_catalog"]["mcp101"]["by_ecosystem"].items()})


if __name__ == "__main__":
    main()
