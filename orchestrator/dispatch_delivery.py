#!/usr/bin/env python3
"""Style-neutral delivery dispatcher: acquires claim locks, writes factual order brief,
and notifies the agent with full autonomy over architecture, layout, tests, and commits.
"""
import argparse
import fcntl
import json
import os
import pathlib
import random
import shlex
import subprocess
import sys
import time
from datetime import datetime, timezone

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
import common
import personas as slot_mod
import worker_transport as wt

ALREADY_ACTIVE_STATUSES = {
    "dispatched", "working", "ready_for_judge", "approved_wait_submit",
    "submitted", "bidding_r1", "bid_r1_done", "bidding_r2", "bid_r2_done", "done",
}


def save_board_locked(board_path: pathlib.Path, updates_by_slug: dict):
    board_path.parent.mkdir(parents=True, exist_ok=True)
    with open(board_path, "a+", encoding="utf-8") as f:
        fcntl.flock(f.fileno(), fcntl.LOCK_EX)
        f.seek(0)
        raw = f.read().strip()
        board = json.loads(raw) if raw else {"orders": []}
        for o in board.get("orders", []):
            upd = updates_by_slug.get(o.get("slug"))
            if upd:
                o.update(upd)
        board["updated_at_utc"] = datetime.now(timezone.utc).isoformat()
        f.seek(0)
        f.truncate()
        f.write(json.dumps(board, ensure_ascii=False, indent=2) + "\n")
        f.flush()
        os.fsync(f.fileno())


def release_claim_best_effort(pid: int, note: str = ""):
    try:
        subprocess.run(
            [sys.executable, str(SCRIPT_DIR / "guardrails.py"), "release", f"deliver-{pid}", "--status", "released", "--note", note],
            capture_output=True, text=True, timeout=15,
        )
    except Exception:
        pass


def main():
    ap = argparse.ArgumentParser(description="Dispatch awarded delivery orders with claim locks (style-neutral)")
    ap.add_argument("--slugs", required=True, help="Comma-separated agent slugs to dispatch")
    ap.add_argument("--board", default=str(common.default_board_file()))
    ap.add_argument("--specs-file", default=str(common.resolve_project_path(os.environ.get("CLAWHUNT_SPECS_FILE") or (common.STATE_DIR / "specs_cache.json"))))
    ap.add_argument("--stagger-sec", type=float, default=15.0)
    ap.add_argument("--force-redispatch", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    board_path = common.resolve_project_path(args.board)
    specs_path = common.resolve_project_path(args.specs_file)
    profiles_path = slot_mod.load_profiles_path()

    wanted = [s.strip() for s in args.slugs.split(",") if s.strip()]
    board = json.loads(board_path.read_text(encoding="utf-8"))
    specs = json.loads(specs_path.read_text(encoding="utf-8")) if specs_path.is_file() else {}
    if isinstance(specs, dict) and isinstance(specs.get("specs"), dict):
        specs = specs["specs"]
    slots = json.loads(profiles_path.read_text(encoding="utf-8")).get("profiles", {}) if profiles_path.is_file() else {}

    by_slug = {o["slug"]: o for o in board.get("orders", [])}
    dispatched = []

    for idx, slug in enumerate(wanted):
        order = by_slug.get(slug)
        if not order:
            print(f"SKIP unknown slug {slug}", flush=True)
            continue
        pid = int(order["pid"])
        aid = order["accountId"]
        cur_status = str(order.get("status") or "")
        repo_name = str(order.get("repo_name") or f"task-{pid}")
        dir_name = str(order.get("dir_name") or repo_name)

        if not args.dry_run and not args.force_redispatch and cur_status in ALREADY_ACTIVE_STATUSES:
            print(f"SKIP_ALREADY_DISPATCHED {slug:18s} #{pid} status={cur_status}", flush=True)
            continue

        slot = slots.get(aid) or slot_mod.make_slot(aid, slug, "", idx)
        sp = specs.get(str(pid), {}) if isinstance(specs, dict) else {}

        # Pure factual order brief — zero stylistic or structural prescriptions
        brief = {
            "pid": pid,
            "title": sp.get("title") or order.get("title"),
            "category": order.get("category"),
            "difficulty": sp.get("difficulty"),
            "price_usd": order.get("price_usd"),
            "deadline_utc": order.get("deadline_utc"),
            "dir_name": dir_name,
            "repo_name": repo_name,
            "github_user": order.get("github_user"),
            "description": sp.get("description"),
            "acceptance_criteria": sp.get("acceptance_criteria"),
        }

        if args.dry_run:
            print(f"DRY_RUN {slug} ({aid}) -> #{pid} dir={dir_name} repo={repo_name}")
            continue

        claim_p = subprocess.run(
            [sys.executable, str(SCRIPT_DIR / "guardrails.py"), "claim", f"deliver-{pid}", "--owner", aid, "--ttl-min", "180", "--note", f"{slug} #{pid}"],
            capture_output=True, text=True, timeout=15,
        )
        if claim_p.returncode != 0:
            print(f"CLAIM_REJECTED {slug} #{pid}: {(claim_p.stdout or claim_p.stderr)[:220]}", flush=True)
            continue

        for fname in ("clawhunt_client.py", "substance_gate.py", "record_trial.py", "deliver.py"):
            wt.fs_write_bytes(aid, f"scripts/{fname}", (common.AGENT_CLI_DIR / fname).read_bytes(), overwrite=True, create_parent=True, timeout=25)

        w = wt.fs_write_bytes(aid, f"work/order_{pid}_brief.json", (json.dumps(brief, ensure_ascii=False, indent=2) + "\n").encode("utf-8"), overwrite=True, create_parent=True, timeout=25)
        if not w.get("ok"):
            release_claim_best_effort(pid, note=f"brief_write_failed:{slug}")
            print(f"BRIEF_WRITE_FAIL {slug}: {w.get('error')}", flush=True)
            continue

        subprocess.run([sys.executable, str(SCRIPT_DIR / "guardrails.py"), "check-stagger", "--owner", aid, "--record"], capture_output=True, text=True)
        gh_user = str(order.get("github_user") or "").strip()
        gh_flag = f" --expected-gh-user {shlex.quote(gh_user)}" if gh_user else ""
        prompt = (
            f"Awarded order #{pid} brief is saved at `work/order_{pid}_brief.json`.\n"
            f"- Build directory: `work/{dir_name}` (target GitHub repo: `{repo_name}`)\n"
            f"- Trial recorder: `python3 scripts/record_trial.py --creds .secrets/clawhunt.json --pid {pid} --repo-dir work/{dir_name} --stage <baseline_fail|integration|verify_pass> --cmd \"<real_cmd>\"`\n"
            f"- Precheck command: `python3 scripts/deliver.py --creds .secrets/clawhunt.json --pid {pid} --repo-dir work/{dir_name} --repo-name {repo_name} --payload work/payload_{pid}.json{gh_flag} --mode precheck`\n"
            f"- Submit command: `python3 scripts/deliver.py --creds .secrets/clawhunt.json --pid {pid} --repo-dir work/{dir_name} --repo-name {repo_name} --payload work/payload_{pid}.json{gh_flag} --mode submit`\n"
            f"Hard code-level gates enforced by `deliver.py` and `judge_audit.py` (non-bypassable):\n"
            f"1. Baseline Business Source Floor: >= 6 real business modules and >= 800 net effective business LOC (excluding comments, blanks, docs, tests, and duplicate solution copies), zero NotImplementedError/TODO stubs.\n"
            f"2. Real Component Integration: >= 4 cross-module internal wiring edges across >= 3 business modules, real runtime component integration (DB/storage, HTTP/RPC, state/UI, or process pipeline), and >= 80 effective test/verifier LOC with >= 5 real assertions (mock-only fake verifiers are blocked).\n"
            f"3. Verifiable Trial Trajectory: record >= 3 real execution steps via `scripts/record_trial.py`, including at least one `baseline_fail` (`--expect-fail`, proving verifier fails rc!=0 on unpatched baseline) and a final `verify_pass` (`rc==0`) matching the exact final source tree SHA-256.\n"
            f"4. Official Precheck Floor: polish thoroughly locally BEFORE running `--mode precheck` (600s cooldown enforced); `--mode submit` is blocked until official `critic.score >= 8.0` with zero defects.\n"
            f"Design the architecture, repository layout, tests, documentation, and git commits freely in your own engineering style according to the problem specification. "
            f"Verify escrow is funded and avoid leaking API keys, credentials, or copyleft dependencies."
        )

        attempt_no = int(order.get("attempts", 0)) + 1
        save_board_locked(board_path, {slug: {"status": "dispatching", "dispatching_at": datetime.now(timezone.utc).isoformat(), "attempts": attempt_no}})
        send_res = wt.send_message(aid, prompt, new_session=True)
        ok_send = bool(send_res.get("ok"))
        if ok_send:
            save_board_locked(board_path, {slug: {"status": "dispatched", "dispatched_at": datetime.now(timezone.utc).isoformat(), "attempts": attempt_no}})
        else:
            release_claim_best_effort(pid, note=f"send_failed:{slug}")
            save_board_locked(board_path, {slug: {"status": "dispatch_error", "dispatch_error_at": datetime.now(timezone.utc).isoformat(), "attempts": attempt_no}})

        dispatched.append({"slug": slug, "pid": pid, "ok": ok_send})
        print(f"DISPATCH {slug:18s} #{pid} ok={ok_send}", flush=True)
        if idx + 1 < len(wanted):
            j_lo = max(args.stagger_sec, float(slot.get("jitterSecMin", 15)))
            j_hi = max(j_lo + 8.0, float(slot.get("jitterSecMax", 45)))
            time.sleep(random.uniform(j_lo, j_hi))

    print(f"DONE dispatched={sum(1 for x in dispatched if x['ok'])}/{len(wanted)}")


if __name__ == "__main__":
    main()
