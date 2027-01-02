#!/usr/bin/env python3
"""Style-neutral delivery dispatcher: acquires claim locks, writes factual order brief,
and notifies the agent with full autonomy over architecture, layout, tests, and commits.
"""
import argparse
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
    "submitted", "bidding_r1", "bid_r1_done", "bidding_r2", "bid_r2_done",
    "done", "accepted", "completed",
}


def save_board_order_atomic(board_path: pathlib.Path, slug: str, pid: int, patch: dict):
    target_key = (str(slug), int(pid))

    def _apply(board: dict):
        matched = False
        for o in board.get("orders", []):
            if not isinstance(o, dict) or o.get("pid") is None:
                continue
            if (str(o.get("slug") or ""), int(o["pid"])) == target_key:
                o.update(patch)
                matched = True
                break
        return matched

    common.atomic_update_board(board_path, _apply)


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
    ap.add_argument("--slugs", default="", help="Comma-separated agent slugs to dispatch")
    ap.add_argument("--pids", default="", help="Optional comma-separated problem PIDs to filter/dispatch")
    ap.add_argument("--board", default=str(common.default_board_file()))
    ap.add_argument("--specs-file", default=str(common.resolve_project_path(os.environ.get("CLAWHUNT_SPECS_FILE") or (common.STATE_DIR / "specs_cache.json"))))
    ap.add_argument("--stagger-sec", type=float, default=15.0)
    ap.add_argument("--force-redispatch", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    wanted_slugs = [s.strip() for s in args.slugs.split(",") if s.strip()]
    wanted_pids = []
    for raw_p in args.pids.split(","):
        tok = raw_p.strip()
        if not tok:
            continue
        try:
            wanted_pids.append(int(tok))
        except ValueError:
            ap.error(f"Invalid PID in --pids: {tok!r}")
    if not wanted_slugs and not wanted_pids:
        ap.error("Provide --slugs and/or --pids")

    board_path = common.resolve_project_path(args.board)
    specs_path = common.resolve_project_path(args.specs_file)
    profiles_path = slot_mod.load_profiles_path()

    board = json.loads(board_path.read_text(encoding="utf-8"))
    specs = json.loads(specs_path.read_text(encoding="utf-8")) if specs_path.is_file() else {}
    if isinstance(specs, dict) and isinstance(specs.get("specs"), dict):
        specs = specs["specs"]
    slots = json.loads(profiles_path.read_text(encoding="utf-8")).get("profiles", {}) if profiles_path.is_file() else {}

    orders = [o for o in board.get("orders", []) if isinstance(o, dict) and o.get("slug") and o.get("pid") is not None]
    by_key = {(str(o["slug"]), int(o["pid"])): o for o in orders}
    wanted_slug_set = set(wanted_slugs)
    wanted_pid_set = set(wanted_pids)

    selected_keys = []
    matched_slugs = set()
    matched_pids = set()
    for o in orders:
        key = (str(o["slug"]), int(o["pid"]))
        slug_ok = (not wanted_slug_set) or (key[0] in wanted_slug_set)
        pid_ok = (not wanted_pid_set) or (key[1] in wanted_pid_set)
        if slug_ok and pid_ok and key not in selected_keys:
            selected_keys.append(key)
            matched_slugs.add(key[0])
            matched_pids.add(key[1])

    for s in wanted_slugs:
        if s not in matched_slugs:
            print(f"SKIP unknown slug {s}", flush=True)
    for p in wanted_pids:
        if p not in matched_pids:
            print(f"SKIP unknown pid {p}", flush=True)

    dispatched = []

    for idx, key in enumerate(selected_keys):
        order = by_key[key]
        slug, pid = key
        aid = str(order.get("accountId") or slug)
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

        script_write_err = None
        for fname in ("clawhunt_client.py", "substance_gate.py", "record_trial.py", "deliver.py"):
            wr = wt.fs_write_bytes(aid, f"scripts/{fname}", (common.AGENT_CLI_DIR / fname).read_bytes(), overwrite=True, create_parent=True, timeout=25)
            if not wr.get("ok"):
                script_write_err = f"{fname}: {wr.get('error')}"
                break
        if script_write_err:
            release_claim_best_effort(pid, note=f"script_write_failed:{slug}")
            print(f"SCRIPT_WRITE_FAIL {slug} #{pid}: {script_write_err}", flush=True)
            dispatched.append({"slug": slug, "pid": pid, "ok": False, "error": script_write_err})
            continue

        w = wt.fs_write_bytes(aid, f"work/order_{pid}_brief.json", (json.dumps(brief, ensure_ascii=False, indent=2) + "\n").encode("utf-8"), overwrite=True, create_parent=True, timeout=25)
        if not w.get("ok"):
            release_claim_best_effort(pid, note=f"brief_write_failed:{slug}")
            print(f"BRIEF_WRITE_FAIL {slug} #{pid}: {w.get('error')}", flush=True)
            dispatched.append({"slug": slug, "pid": pid, "ok": False, "error": w.get("error")})
            continue

        stagger_ok, stagger_res = common.enforce_stagger(aid)
        if not stagger_ok:
            release_claim_best_effort(pid, note=f"stagger_blocked:{slug}")
            print(f"STAGGER_BLOCKED {slug} #{pid}: {stagger_res}", flush=True)
            dispatched.append({"slug": slug, "pid": pid, "ok": False, "error": "stagger_blocked"})
            continue

        require_judge = str(common.get_setting("CLAWHUNT_REQUIRE_JUDGE_APPROVAL", "0")).strip().lower() in ("1", "true", "yes", "on")
        if require_judge:
            mwr = wt.fs_write_bytes(aid, ".secrets/require_judge_approval", b"1\n", overwrite=True, create_parent=True, timeout=25)
            if not mwr.get("ok"):
                release_claim_best_effort(pid, note=f"judge_marker_write_failed:{slug}")
                print(f"JUDGE_MARKER_WRITE_FAIL {slug} #{pid}: {mwr.get('error')}", flush=True)
                dispatched.append({"slug": slug, "pid": pid, "ok": False, "error": str(mwr.get("error"))})
                continue

        gh_user = str(order.get("github_user") or "").strip()
        gh_flag = f" --expected-gh-user {shlex.quote(gh_user)}" if gh_user else ""
        judge_flag = " --require-judge-approval" if require_judge else ""
        judge_note = (
            " Stop after `--mode precheck` passes and wait for Host Judge approval before calling `--mode submit`."
            if require_judge else ""
        )
        prompt = (
            f"Awarded order #{pid} brief is saved at `work/order_{pid}_brief.json`.\n"
            f"- Build directory: `work/{dir_name}` (target GitHub repo: `{repo_name}`)\n"
            f"- Trial recorder: `python3 scripts/record_trial.py --creds .secrets/clawhunt.json --pid {pid} --repo-dir work/{dir_name} --stage <baseline_fail|integration|verify_pass> --cmd \"<real_cmd>\"`\n"
            f"- Precheck command: `python3 scripts/deliver.py --creds .secrets/clawhunt.json --pid {pid} --repo-dir work/{dir_name} --repo-name {repo_name} --payload work/payload_{pid}.json{gh_flag} --mode precheck`\n"
            f"- Submit command: `python3 scripts/deliver.py --creds .secrets/clawhunt.json --pid {pid} --repo-dir work/{dir_name} --repo-name {repo_name} --payload work/payload_{pid}.json{gh_flag} --mode submit{judge_flag}`\n"
            f"Hard code-level gates enforced by `deliver.py` and `judge_audit.py` (non-bypassable):\n"
            f"1. Baseline Business Source Floor: >= 6 real business modules and >= 800 net effective business LOC (excluding comments, blanks, docs, tests, and duplicate solution copies), zero NotImplementedError/TODO stubs.\n"
            f"2. Real Component Integration: >= 4 cross-module internal wiring edges across >= 3 business modules, real runtime component integration (DB/storage, HTTP/RPC, state/UI, or process pipeline), and >= 80 effective test/verifier LOC with >= 5 real assertions (mock-only fake verifiers are blocked).\n"
            f"3. Verifiable Trial Trajectory: record >= 3 real execution steps via `scripts/record_trial.py`, including at least one `baseline_fail` (`--expect-fail`, proving verifier fails rc!=0 on unpatched baseline) and a final `verify_pass` (`rc==0`) matching the exact final source tree SHA-256.\n"
            f"4. Official Precheck Floor: polish thoroughly locally BEFORE running `--mode precheck` (600s cooldown enforced); `--mode submit` is blocked until official `critic.score >= 8.0` with zero defects.{judge_note}\n"
            f"Design the architecture, repository layout, tests, documentation, and git commits freely in your own engineering style according to the problem specification. "
            f"Verify escrow is funded and avoid leaking API keys, credentials, or copyleft dependencies."
        )

        attempt_no = int(order.get("attempts", 0)) + 1
        save_board_order_atomic(board_path, slug, pid, {"status": "dispatching", "dispatching_at": datetime.now(timezone.utc).isoformat(), "attempts": attempt_no})
        send_res = wt.send_message(aid, prompt, new_session=True)
        ok_send = bool(send_res.get("ok"))
        if ok_send:
            save_board_order_atomic(board_path, slug, pid, {"status": "dispatched", "dispatched_at": datetime.now(timezone.utc).isoformat(), "attempts": attempt_no})
        else:
            release_claim_best_effort(pid, note=f"send_failed:{slug}")
            save_board_order_atomic(board_path, slug, pid, {"status": "dispatch_error", "dispatch_error_at": datetime.now(timezone.utc).isoformat(), "attempts": attempt_no})

        dispatched.append({"slug": slug, "pid": pid, "ok": ok_send})
        print(f"DISPATCH {slug:18s} #{pid} ok={ok_send}", flush=True)
        if idx + 1 < len(selected_keys):
            j_lo = max(args.stagger_sec, float(slot.get("jitterSecMin", 15)))
            j_hi = max(j_lo + 8.0, float(slot.get("jitterSecMax", 45)))
            time.sleep(random.uniform(j_lo, j_hi))

    print(f"DONE dispatched={sum(1 for x in dispatched if x['ok'])}/{len(selected_keys)}")


if __name__ == "__main__":
    main()
