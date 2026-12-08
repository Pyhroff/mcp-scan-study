"""Draw a deterministic stratified random sample of findings from mcpaudit for manual TP/FP auditing.

Sample quotas:
- MCP102: 20 findings (strictly redacted; never prints or records secret values or repo names)
- MCP105: all findings
- Every other rule with findings (MCP101, MCP103, MCP104, MCP107, MCP108): 8 findings each
"""
from __future__ import annotations

import csv
import json
import math
import random
import re
from collections import defaultdict
from pathlib import Path

from mcpaudit.config import load_config

BASE = Path(__file__).resolve().parent
RAW = BASE / "raw"
OUT = BASE / "out"

SEED = 20261208112  # 0.11.1 sample used 20261208111; a fresh draw after the 0.11.2 rule changes
QUOTAS = {
    "MCP101": 8,
    "MCP102": 20,
    "MCP103": 8,
    "MCP104": 8,
    "MCP105": None,  # all findings
    "MCP107": 8,
    "MCP108": 8,
}


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return round(-sum((s.count(c) / n) * math.log2(s.count(c) / n) for c in set(s)), 2)


def safe_redact_value(v: str) -> str:
    """Describe value shape without revealing ANY secret characters."""
    s = v.strip()
    if not s:
        return "<empty>"
    m = re.match(r"^([a-z][a-z0-9+.-]*://)([^:@/\s]+):([^@/\s]+)@([^/\s]+)(.*)$", s, re.I)
    if m:
        scheme, user, pwd, host, rest = m.groups()
        common_dev_pwds = {
            "postgres", "password", "root", "admin", "secret", "test", "dev", "local",
            "123456", "pass", "example", "changeme", "mysecretpassword", "postgres123", "admin123",
        }
        is_dev = pwd.lower() in common_dev_pwds
        return (
            f"{scheme}{user}:<REDACTED len={len(pwd)} ent={shannon_entropy(pwd)} "
            f"dev_word={is_dev} alpha_only={bool(re.fullmatch(r'[A-Za-z_-]+', pwd))}>"
            f"@{host}{rest.split('?')[0]}"
        )
    if re.match(r"^https?://", s, re.I) and "?" in s:
        base, q = s.split("?", 1)
        keys = [p.split("=", 1)[0] for p in q.split("&") if "=" in p]
        return f"{base}?<REDACTED_PARAMS:{','.join(keys)}>"
    if "${" in s or s.startswith("$") or (s.startswith("<") and s.endswith(">")):
        return f"<TEMPLATE len={len(s)}>"
    has_upper = any(c.isupper() for c in s)
    has_lower = any(c.islower() for c in s)
    has_digit = any(c.isdigit() for c in s)
    has_sym = any(not c.isalnum() for c in s)
    non_ascii = any(ord(c) > 127 for c in s)
    low = s.lower()
    dummy_hit = any(
        w in low
        for w in (
            "test", "demo", "fake", "sample", "example", "dummy", "mock", "dev", "local",
            "postgres", "password", "secret", "admin", "token", "apikey", "insert", "enter", "put_", "your_",
        )
    )
    looks_uuid = bool(re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", s))
    looks_jwt = bool(re.match(r"^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$", s))
    looks_known = bool(
        re.match(
            r"^(ghp_|gho_|github_pat_|sk-ant-|sk-proj-|sk-|AKIA|ASIA|xox[abprs]-|AIza|sk_live_|rk_live_|glpat-|npm_|hf_|gsk_|pplx-|xai-|ntn_|secret_|lin_api_)",
            s,
        )
    )
    has_under_words = s.count("_") >= 2 and not has_digit
    return (
        f"<REDACTED len={len(s)} ent={shannon_entropy(s)} u={has_upper} l={has_lower} d={has_digit} "
        f"sym={has_sym} non_ascii={non_ascii} uuid={looks_uuid} jwt={looks_jwt} "
        f"known={looks_known} dummy={dummy_hit} under_words={has_under_words}>"
    )


def redact_detail_if_102(rule: str, detail: str) -> str:
    if rule != "MCP102":
        return detail
    prefix = detail.split(". Anything that can read", 1)[0]
    return re.sub(r"\S*…\s*\((\d+)\s+chars\)", r"<REDACTED len=\1>", prefix)


def sample_findings(merged: dict) -> list[tuple[int, dict]]:
    rng = random.Random(SEED)
    by_rule: dict[str, list[tuple[int, dict]]] = defaultdict(list)
    for idx, f in enumerate(merged["findings"]):
        r = f.get("rule", "")
        if r in QUOTAS:
            by_rule[r].append((idx, f))
    out: list[tuple[int, dict]] = []
    for rule, quota in QUOTAS.items():
        pool = by_rule[rule]
        if quota is None or quota >= len(pool):
            chosen = list(pool)
        else:
            chosen = rng.sample(pool, quota)
        out.extend(chosen)
    return out


def main() -> None:
    merged = json.loads((OUT / "merged_report.json").read_text(encoding="utf-8"))
    index_rows = list(csv.DictReader((OUT / "index.csv").open("r", encoding="utf-8")))
    path_to_meta = {str((RAW / r["local_relpath"]).resolve()).lower(): r for r in index_rows}

    chosen = sample_findings(merged)
    print(f"Total sampled findings: {len(chosen)} (seed={SEED})")
    for sid, (_, f) in enumerate(chosen, 1):
        rule = f.get("rule", "")
        fp = Path(f["file"])
        p_norm = str(fp.resolve()).lower()
        meta = path_to_meta.get(p_norm, {})
        orig_path = meta.get("path", fp.name)
        det = redact_detail_if_102(rule, f.get("detail", ""))
        print(f"[{sid:02d}] {rule} ({f.get('severity')}) | path={orig_path} | server={f.get('server')} | line={f.get('line')}")
        print(f"     detail: {det[:220]}")
        try:
            entries = load_config(fp, client=f.get("client", "MCP config"))
            e = next((x for x in entries if x.name == f.get("server")), None)
            if e is not None:
                if rule == "MCP102":
                    # Print ONLY redacted shapes of triggering env/header/arg/url fields
                    for k, v in e.env.items():
                        if f"env {k}" in det:
                            print(f"     env.{k} = {safe_redact_value(v)}")
                    for k, v in e.headers.items():
                        if f"header {k}" in det:
                            print(f"     header.{k} = {safe_redact_value(v)}")
                    for ai, a in enumerate(e.args, 1):
                        if f"argument {ai}" in det:
                            prev = e.args[ai - 2] if ai >= 2 else ""
                            if "=" in a and (a.startswith("--") or prev in ("-e", "--env")):
                                ak, av = a.split("=", 1)
                                print(f"     arg[{ai}] ({prev!r} {ak}=) = {safe_redact_value(av)}")
                            else:
                                print(f"     arg[{ai}] (prev={prev!r}) = {safe_redact_value(a)}")
                    if "url:" in det and e.url:
                        print(f"     url = {safe_redact_value(e.url)}")
                else:
                    view = {
                        "command": e.command,
                        "args": e.args,
                        "url": e.url,
                        "autoApprove": e.raw.get("autoApprove") or e.raw.get("alwaysAllow") or e.raw.get("trust"),
                    }
                    print(f"     entry : {json.dumps(view, ensure_ascii=False)[:240]}")
        except Exception as exc:
            print(f"     load_error: {exc}")


if __name__ == "__main__":
    main()
