#!/usr/bin/env python3
"""Host disk hygiene: rotate oversized logs, remove stale temp files, and prune unused Docker caches."""
import argparse
import json
import os
import pathlib
import shutil
import subprocess
import time
from datetime import datetime, timezone

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = SCRIPT_DIR.parent


def trim_log(path: pathlib.Path, max_bytes: int, keep_lines: int) -> dict | None:
    if not path.is_file():
        return None
    size = path.stat().st_size
    if size <= max_bytes:
        return None
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    tail = "\n".join(lines[-keep_lines:]) + "\n"
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(tail, encoding="utf-8")
    os.replace(str(tmp), str(path))
    return {"file": str(path), "before_mb": round(size / (1024 * 1024), 2), "after_mb": round(path.stat().st_size / (1024 * 1024), 2)}


def main():
    ap = argparse.ArgumentParser(description="Clean oversized logs, stale .tmp files, and unused Docker build caches")
    ap.add_argument("--max-log-mb", type=float, default=10.0)
    ap.add_argument("--keep-lines", type=int, default=2000)
    ap.add_argument("--tmp-age-hours", type=float, default=24.0)
    ap.add_argument("--skip-docker", action="store_true")
    args = ap.parse_args()

    max_bytes = int(args.max_log_mb * 1024 * 1024)
    cutoff = time.time() - (args.tmp_age_hours * 3600.0)

    log_candidates = []
    for base in (PROJECT_ROOT / "state", PROJECT_ROOT / "config" / "proxy-hub"):
        if base.is_dir():
            log_candidates.extend(sorted(base.glob("*.log")))

    trimmed = []
    for lp in log_candidates:
        rec = trim_log(lp, max_bytes, args.keep_lines)
        if rec:
            trimmed.append(rec)

    removed_tmp = 0
    for pattern_root in (PROJECT_ROOT / "state", PROJECT_ROOT / "workspaces"):
        if not pattern_root.is_dir():
            continue
        for p in pattern_root.rglob("*.tmp"):
            try:
                if p.is_file() and p.stat().st_mtime < cutoff:
                    p.unlink()
                    removed_tmp += 1
            except Exception:
                pass

    docker_pruned = {}
    if not args.skip_docker and shutil.which("docker"):
        for label, cmd in (
            ("dangling_images", ["docker", "image", "prune", "-f"]),
            ("build_cache", ["docker", "builder", "prune", "-f", "--filter", "until=72h"]),
        ):
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
                last = [ln.strip() for ln in (proc.stdout or "").splitlines() if ln.strip()]
                docker_pruned[label] = last[-1] if last else f"rc={proc.returncode}"
            except Exception as e:
                docker_pruned[label] = f"err:{str(e)[:120]}"

    du = shutil.disk_usage("/")
    used_pct = round(du.used / du.total * 100.0, 1)
    print(json.dumps({
        "ok": used_pct < 85.0,
        "ts_utc": datetime.now(timezone.utc).isoformat(),
        "disk_used_pct": used_pct,
        "disk_avail_gb": round(du.free / (1024 ** 3), 2),
        "disk_warn": used_pct >= 80.0,
        "trimmed_logs": trimmed,
        "removed_tmp": removed_tmp,
        "docker_pruned": docker_pruned,
    }, ensure_ascii=False))


if __name__ == "__main__":
    main()
