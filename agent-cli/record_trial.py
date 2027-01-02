#!/usr/bin/env python3
"""Real subprocess trial-execution recorder for ClawHunt engineering deliveries.

Executes a real build, baseline-red, integration, or final-green verification command inside
`--repo-dir`, binds the execution receipt to the exact current `source_tree_sha256`, and
appends the sanitized step to `<secrets-dir>/trial_trace_{pid}.json`.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import subprocess
import sys
import time
from datetime import datetime, timezone

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import clawhunt_client as ch
import substance_gate as sg

VALID_STAGES = ("explore", "build", "baseline_fail", "red", "negative_control", "integration", "verify_pass", "green")


def main():
    ap = argparse.ArgumentParser(description="Record real subprocess verification & trial trajectory steps")
    ap.add_argument("--pid", type=int, required=True)
    ap.add_argument("--repo-dir", required=True)
    ap.add_argument("--stage", choices=VALID_STAGES, required=True)
    ap.add_argument("--cmd", required=True, help="Shell command to execute inside --repo-dir")
    ap.add_argument("--creds", default=ch.DEFAULT_CREDS_PATH)
    ap.add_argument("--secrets-dir", default="", help="Defaults to parent directory of --creds")
    ap.add_argument("--timeout", type=int, default=300)
    ap.add_argument("--expect-fail", action="store_true", help="Exit 0 when recording an expected baseline_fail/red step (rc != 0)")
    args = ap.parse_args()

    cmd_s = args.cmd.strip()
    if not cmd_s or sg.FAKE_TRIAL_CMD_RE.search(cmd_s):
        print(json.dumps({"ok": False, "error": "fake_or_trivial_trial_command_blocked", "cmd": cmd_s}, ensure_ascii=False))
        sys.exit(3)

    repo_dir = pathlib.Path(args.repo_dir).expanduser().resolve()
    if not repo_dir.is_dir():
        print(json.dumps({"ok": False, "error": "repo_dir_not_found", "repo_dir": str(repo_dir)}))
        sys.exit(2)

    creds_path = pathlib.Path(args.creds).expanduser()
    secrets_dir = pathlib.Path(args.secrets_dir).expanduser() if args.secrets_dir else creds_path.parent
    secrets_dir.mkdir(parents=True, exist_ok=True)
    trace_path = secrets_dir / f"trial_trace_{args.pid}.json"

    ts_start = datetime.now(timezone.utc)
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            cmd_s,
            cwd=repo_dir,
            shell=True,
            capture_output=True,
            text=True,
            timeout=max(10, args.timeout),
        )
        rc = proc.returncode
        out_s = proc.stdout or ""
        err_s = proc.stderr or ""
    except subprocess.TimeoutExpired as exc:
        rc = -1
        out_s = exc.stdout if isinstance(exc.stdout, str) else ""
        err_s = f"TIMEOUT after {args.timeout}s"

    dur_ms = round((time.monotonic() - t0) * 1000.0, 2)
    ts_end = datetime.now(timezone.utc)
    combined = (out_s + ("\n" + err_s if err_s else "")).strip()
    out_sha = hashlib.sha256(combined.encode("utf-8", errors="replace")).hexdigest()
    tree_sha = sg.compute_source_tree_sha256(repo_dir)

    git_head = None
    if (repo_dir / ".git").exists():
        gh = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo_dir, capture_output=True, text=True)
        if gh.returncode == 0:
            git_head = gh.stdout.strip()

    doc = {"pid": args.pid, "runs": []}
    if trace_path.is_file():
        try:
            loaded = json.loads(trace_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict) and isinstance(loaded.get("runs"), list):
                doc = loaded
        except Exception:
            doc = {"pid": args.pid, "runs": []}

    step = {
        "run_index": len(doc["runs"]) + 1,
        "stage": args.stage,
        "cmd": cmd_s,
        "ts_start_utc": ts_start.isoformat(),
        "ts_end_utc": ts_end.isoformat(),
        "duration_ms": max(0.1, dur_ms),
        "returncode": rc,
        "stdout_lines": len(out_s.splitlines()),
        "stderr_lines": len(err_s.splitlines()),
        "output_chars": len(combined),
        "output_sha256": out_sha,
        "output_excerpt": ch.sanitize(combined[-600:]) if combined else "",
        "source_tree_sha256": tree_sha,
        "git_head": git_head,
    }
    doc["pid"] = args.pid
    doc["updated_at_utc"] = ts_end.isoformat()
    doc["runs"].append(step)
    ch.write_secure_json(trace_path, doc)

    expect_negative = args.expect_fail or args.stage in ("baseline_fail", "red", "negative_control")
    step_ok = (rc != 0) if expect_negative else (rc == 0)
    print(json.dumps({
        "ok": step_ok,
        "pid": args.pid,
        "run_index": step["run_index"],
        "stage": args.stage,
        "returncode": rc,
        "duration_ms": step["duration_ms"],
        "output_chars": step["output_chars"],
        "source_tree_sha256": tree_sha,
        "trace_file": str(trace_path),
    }, ensure_ascii=False))
    sys.exit(0 if step_ok else 4)


if __name__ == "__main__":
    main()
