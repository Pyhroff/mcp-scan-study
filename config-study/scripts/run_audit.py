"""Run mcpaudit `config --json` in batches over mcp-study/raw/ and merge reports."""
from __future__ import annotations

import csv
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
RAW_DIR = BASE_DIR / "raw"
OUT_DIR = BASE_DIR / "out"
BATCH_DIR = OUT_DIR / "batches"
BATCH_SIZE = 50


def resolve_mcpaudit_python() -> str:
    """Locate the Python interpreter inside the pipx venv for pyhroff-mcpaudit."""
    env_override = os.environ.get("MCPAUDIT_PYTHON")
    if env_override and Path(env_override).exists():
        return env_override
    try:
        venvs = subprocess.check_output(
            [sys.executable, "-m", "pipx", "environment", "--value", "PIPX_LOCAL_VENVS"],
            text=True,
        ).strip()
        for rel in ("Scripts/python.exe", "bin/python"):
            cand = Path(venvs) / "pyhroff-mcpaudit" / rel
            if cand.exists():
                return str(cand)
    except Exception:
        pass
    return sys.executable


def run_mcpaudit(py_exe: str, out_json: Path, paths: list[str]) -> tuple[int, str]:
    code = (
        "import sys; from mcpaudit.cli import app; "
        "sys.argv = ['mcpaudit', 'config', '--json', sys.argv[1], '--', *sys.argv[2:]]; "
        "app()"
    )
    cmd = [py_exe, "-c", code, str(out_json), *paths]
    res = subprocess.run(cmd, capture_output=True, text=True)
    lines = (res.stderr or res.stdout or "").strip().splitlines()
    last_err = lines[-1][:200] if lines else ""
    return res.returncode, last_err


def main() -> None:
    if BATCH_DIR.exists():
        shutil.rmtree(BATCH_DIR)
    BATCH_DIR.mkdir(parents=True, exist_ok=True)

    py_exe = resolve_mcpaudit_python()
    index_path = OUT_DIR / "index.csv"
    rows = list(csv.DictReader(index_path.open("r", encoding="utf-8")))
    file_paths = [
        str((RAW_DIR / r["local_relpath"]).resolve())
        for r in rows
        if (RAW_DIR / r["local_relpath"]).exists()
    ]
    print(f"Scanning {len(file_paths)} files using {py_exe}", flush=True)

    t0 = time.time()
    cli_crash_files: list[dict] = []
    batch_files: list[Path] = []
    total_batches = (len(file_paths) + BATCH_SIZE - 1) // BATCH_SIZE

    for i in range(0, len(file_paths), BATCH_SIZE):
        b_idx = i // BATCH_SIZE
        chunk = file_paths[i : i + BATCH_SIZE]
        out_json = BATCH_DIR / f"batch_{b_idx:03d}.json"
        rc, err = run_mcpaudit(py_exe, out_json, chunk)
        if not out_json.exists():
            # Fallback: scan this batch file-by-file so a single bad file does not drop the batch
            merged_chunk = {
                "tool": "mcpaudit config",
                "version": "",
                "files": [],
                "summary": {"low": 0, "medium": 0, "high": 0, "critical": 0},
                "findings": [],
            }
            for j, fp in enumerate(chunk):
                tmp = BATCH_DIR / f"retry_{b_idx:03d}_{j:02d}.json"
                f_rc, f_err = run_mcpaudit(py_exe, tmp, [fp])
                if tmp.exists():
                    d = json.loads(tmp.read_text(encoding="utf-8"))
                    merged_chunk["version"] = d.get("version") or merged_chunk["version"]
                    merged_chunk["files"].extend(d.get("files", []))
                    merged_chunk["findings"].extend(d.get("findings", []))
                    for sev in ("low", "medium", "high", "critical"):
                        merged_chunk["summary"][sev] += d.get("summary", {}).get(sev, 0)
                    tmp.unlink()
                else:
                    cli_crash_files.append({"batch": b_idx, "rc": f_rc, "error": f_err})
            out_json.write_text(json.dumps(merged_chunk, indent=2), encoding="utf-8")
        batch_files.append(out_json)
        if (b_idx + 1) % 10 == 0 or b_idx + 1 == total_batches:
            print(f"  Completed batch {b_idx + 1}/{total_batches} ({time.time() - t0:.1f}s)", flush=True)

    merged = {
        "tool": "mcpaudit config",
        "version": "",
        "files": [],
        "summary": {"low": 0, "medium": 0, "high": 0, "critical": 0},
        "findings": [],
        "cli_crash_files": cli_crash_files,
    }
    for bf in sorted(batch_files):
        d = json.loads(bf.read_text(encoding="utf-8"))
        if d.get("version"):
            merged["version"] = d["version"]
        merged["files"].extend(d.get("files", []))
        merged["findings"].extend(d.get("findings", []))
        for sev in ("low", "medium", "high", "critical"):
            merged["summary"][sev] += d.get("summary", {}).get(sev, 0)

    merged_path = OUT_DIR / "merged_report.json"
    merged_path.write_text(json.dumps(merged, indent=2), encoding="utf-8")
    print(
        f"Done ({merged['version']}): files={len(merged['files'])}, "
        f"cli_crashes={len(cli_crash_files)}, findings={len(merged['findings'])}, "
        f"summary={merged['summary']}",
        flush=True,
    )
    for cf in cli_crash_files:
        print("  CLI_CRASH:", cf, flush=True)


if __name__ == "__main__":
    main()
