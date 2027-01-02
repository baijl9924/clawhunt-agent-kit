#!/usr/bin/env python3
"""Optional automated Host Judge sweeper across active delivery board orders."""
import argparse
import json
import pathlib
import shlex
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
import common
import worker_transport as wt


def read_json(aid: str, rel: str, retries: int = 3):
    for att in range(retries):
        r = wt.fs_read_bytes(aid, rel, timeout=15)
        if r.get("ok"):
            try:
                return json.loads(r["raw_bytes"].decode("utf-8", "replace"))
            except Exception:
                return None
        if r.get("error") and "not_found" in str(r.get("error")):
            return None
        time.sleep(1.0 * (att + 1))
    return None


def probe_order(o: dict) -> dict:
    aid, pid, slug = o["accountId"], int(o["pid"]), o["slug"]
    rec = read_json(aid, f".secrets/delivery_receipt_{pid}.json", retries=2)
    if rec and (rec.get("submitted") or rec.get("submit_http") in (200, 201)):
        return {"slug": slug, "pid": pid, "state": "submitted", "rec": rec}
    pre = read_json(aid, f".secrets/precheck_{pid}.json", retries=2)
    if pre:
        return {"slug": slug, "pid": pid, "state": "precheck", "pre": pre}
    ls = wt.fs_list(aid, f"work/{o.get('dir_name', '')}", timeout=10)
    n = len(((ls.get("data") or {}).get("entries") or (ls.get("data") or {}).get("files") or [])) if ls.get("ok") else -1
    return {"slug": slug, "pid": pid, "state": "building", "files": n}


def main():
    ap = argparse.ArgumentParser(description="Automated Host Judge sweeper for delivery board")
    ap.add_argument("--board", default=str(common.default_board_file()))
    ap.add_argument("--docker-policy", choices=["always", "sample", "skip"], default="always")
    ap.add_argument("--max-judge", type=int, default=6)
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--quiet-idle", action="store_true", help="Exit silently when no active non-submitted orders exist")
    args = ap.parse_args()

    board_path = common.resolve_project_path(args.board)
    if not board_path.is_file():
        if not args.quiet_idle:
            print(f"=== SWEEP IDLE (board not found: {board_path}) ===")
        return
    board = json.loads(board_path.read_text(encoding="utf-8"))
    orders = board.get("orders", [])
    active_orders = [
        o for o in orders
        if isinstance(o, dict) and str(o.get("status") or "").lower() not in ("submitted", "accepted", "completed", "cancelled", "refunded")
    ]
    if not active_orders:
        if not args.quiet_idle:
            print(f"=== SWEEP IDLE ({len(orders)} total orders, 0 active) ===")
        return
    by_key = {
        (o["slug"], int(o["pid"])): o
        for o in orders
        if isinstance(o, dict) and o.get("slug") and o.get("pid") is not None
    }

    with ThreadPoolExecutor(max_workers=4) as ex:
        probes = list(ex.map(probe_order, active_orders))

    submitted, newly_approved, judge_failed, precheck_failed, building, already_approved = [], [], [], [], [], []
    judged_this_run = 0
    changed = False

    for p in probes:
        o = by_key[(p["slug"], int(p["pid"]))]
        pid, aid, st = int(o["pid"]), o["accountId"], p["state"]

        if st == "submitted":
            rec = p["rec"]
            if o.get("status") != "submitted":
                o["status"] = "submitted"
                o["submitted_at"] = rec.get("ts")
                o["repo_url"] = rec.get("repo_url")
                o["commit_sha"] = rec.get("commit_sha")
                o["judge_score"] = rec.get("judge_score", o.get("judge_score"))
                changed = True
                subprocess.run(
                    [sys.executable, str(SCRIPT_DIR / "guardrails.py"), "release", f"deliver-{pid}", "--status", "submitted",
                     "--note", f"{o.get('agent', o['slug'])} #{pid} HTTP{rec.get('submit_http')}"],
                    capture_output=True, text=True, timeout=15,
                )
            submitted.append((o["slug"], o.get("agent"), pid, o.get("price_usd", 0), rec.get("submit_http")))
            continue

        if st == "building":
            building.append((o["slug"], o.get("agent"), pid, p.get("files")))
            continue

        pre = p["pre"]
        sha = str(pre.get("commit_sha") or "")
        sc = (pre.get("critic") or {}).get("score")
        http_c = pre.get("precheck_http")
        defs = pre.get("defects") or []

        if not pre.get("precheck_ok"):
            o["last_precheck_sha"], o["last_precheck_http"], o["last_precheck_score"] = sha, http_c, sc
            changed = True
            precheck_failed.append((o["slug"], o.get("agent"), pid, http_c, sc, len(defs), sha[:8]))
            continue

        if o.get("status") == "approved_wait_submit" and o.get("approved_sha") == sha:
            already_approved.append((o["slug"], o.get("agent"), pid, sha[:8]))
            continue

        if o.get("last_judge_failed_sha") == sha:
            judge_failed.append((o["slug"], o.get("agent"), pid, sha[:8], o.get("last_judge_failures")))
            continue

        if args.dry_run or judged_this_run >= args.max_judge:
            building.append((o["slug"], o.get("agent"), pid, f"READY_FOR_JUDGE(score={sc},sha={sha[:8]})"))
            continue

        judged_this_run += 1
        print(f">>> JUDGING {o['slug']} #{pid} sha={sha[:10]} ...", flush=True)
        cmd = [sys.executable, str(SCRIPT_DIR / "judge_audit.py"), aid, "--pid", str(pid), "--docker-policy", args.docker_policy, "--approve"]
        jp = subprocess.run(cmd, capture_output=True, text=True, timeout=240)
        try:
            jres = json.loads(jp.stdout)
        except Exception:
            jres = {"ok": False, "failures": [f"judge_parse_err rc={jp.returncode}: {(jp.stdout or jp.stderr)[:250]}"]}

        if jres.get("ok") and jres.get("approved_written"):
            o["status"] = "approved_wait_submit"
            o["approved_sha"] = jres.get("commit_sha") or sha
            o["judge_score"] = jres.get("judge_score")
            o["report_sim"] = jres.get("report_sim")
            o["code_sim"] = jres.get("code_sim")
            o["repo_url"] = jres.get("repo_url")
            changed = True

            gh_user = str(o.get("github_user") or "").strip()
            gh_flag = f" --expected-gh-user {shlex.quote(gh_user)}" if gh_user else ""
            sub_prompt = (
                f"Host Judge audit passed for order #{pid} (commit `{o['approved_sha']}`). "
                f"Approval saved to `.secrets/judge_approval_{pid}.json`.\n"
                f"Submit with: `python3 scripts/deliver.py --creds .secrets/clawhunt.json --pid {pid} "
                f"--repo-dir work/{o['dir_name']} --repo-name {o['repo_name']} --payload work/payload_{pid}.json{gh_flag} --mode submit`"
            )
            send_res = wt.send_message(aid, sub_prompt, new_session=True)
            newly_approved.append((o["slug"], o.get("agent"), pid, o.get("price_usd", 0), jres.get("judge_score"), bool(send_res.get("ok"))))
        else:
            fails = jres.get("failures") or []
            if not (len(fails) == 1 and "502" in str(fails[0])):
                o["last_judge_failed_sha"] = sha
                o["last_judge_failures"] = fails
                changed = True
            judge_failed.append((o["slug"], o.get("agent"), pid, sha[:8], fails))

    if changed:
        board["updated_at_utc"] = datetime.now(timezone.utc).isoformat()
        board_path.write_text(json.dumps(board, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    tot_sub_usd = sum(float(x[3] or 0) for x in submitted)
    print(f"\n=== SWEEP SUMMARY ({len(orders)} orders) ===")
    print(f"SUBMITTED ({len(submitted)}, ${tot_sub_usd:.2f}): {[(x[1], x[2], f'${float(x[3] or 0):.0f}') for x in submitted]}")
    print(f"NEWLY_APPROVED_SENT ({len(newly_approved)}): {newly_approved}")
    print(f"WAIT_SUBMIT_RECEIPT ({len(already_approved)}): {already_approved}")
    print(f"JUDGE_FAILED ({len(judge_failed)}): {judge_failed}")
    print(f"PRECHECK_BELOW_OR_429 ({len(precheck_failed)}): {precheck_failed}")
    print(f"BUILDING ({len(building)}): {building}")


if __name__ == "__main__":
    main()
