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

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
import common
import worker_transport as wt

TERMINAL_STATUSES = ("submitted", "accepted", "completed", "done", "cancelled", "refunded")
TRANSIENT_ERR_MARKERS = (
    "502", "503", "504", "timeout", "timed out", "timed_out",
    "bad gateway", "gateway timeout", "temporarily unavailable",
    "connection reset", "econnreset", "econnrefused", "service unavailable",
)


def _is_transient_failure(fails: list) -> bool:
    if not fails:
        return False
    return all(any(m in str(item).lower() for m in TRANSIENT_ERR_MARKERS) for item in fails)


def _patch_board_order(board_path: pathlib.Path, slug: str, pid: int, patch: dict):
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


def _run_judge_subprocess(cmd: list[str], timeout_sec: int) -> tuple[int, str, str, bool]:
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        out, err = proc.communicate(timeout=timeout_sec)
        return proc.returncode, out or "", err or "", False
    except subprocess.TimeoutExpired:
        proc.terminate()
        try:
            out, err = proc.communicate(timeout=8)
        except subprocess.TimeoutExpired:
            proc.kill()
            out, err = proc.communicate()
        return -1, out or "", err or f"judge_timeout_after_{timeout_sec}s", True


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
    if rec and (rec.get("submitted") is True or rec.get("submit_http") in (200, 201)):
        return {"slug": slug, "pid": pid, "state": "submitted", "rec": rec}
    pre = read_json(aid, f".secrets/precheck_{pid}.json", retries=2)
    if pre:
        return {"slug": slug, "pid": pid, "state": "precheck", "pre": pre}
    dir_name = str(o.get("dir_name") or o.get("repo_name") or f"task-{pid}")
    ls = wt.fs_list(aid, f"work/{dir_name}", timeout=10)
    n = len(((ls.get("data") or {}).get("entries") or (ls.get("data") or {}).get("files") or [])) if ls.get("ok") else -1
    return {"slug": slug, "pid": pid, "state": "building", "files": n}


def main():
    ap = argparse.ArgumentParser(description="Automated Host Judge sweeper for delivery board")
    ap.add_argument("--board", default=str(common.default_board_file()))
    ap.add_argument("--docker-policy", choices=["always", "sample", "skip"], default="always")
    ap.add_argument("--max-judge", type=int, default=6)
    ap.add_argument("--judge-timeout", type=int, default=660, help="Per-order judge_audit.py wall-clock timeout in seconds")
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
        if isinstance(o, dict) and str(o.get("status") or "").lower() not in TERMINAL_STATUSES
    ]
    if not active_orders:
        if not args.quiet_idle:
            print(f"=== SWEEP IDLE ({len(orders)} total orders, 0 active) ===")
        return
    by_key = {
        (str(o["slug"]), int(o["pid"])): o
        for o in orders
        if isinstance(o, dict) and o.get("slug") and o.get("pid") is not None
    }

    with ThreadPoolExecutor(max_workers=4) as ex:
        probes = list(ex.map(probe_order, active_orders))

    submitted, newly_approved, judge_failed, precheck_failed, building, already_approved = [], [], [], [], [], []
    judged_this_run = 0

    for p in probes:
        key = (str(p["slug"]), int(p["pid"]))
        o = by_key[key]
        slug, pid = key
        aid, st = o["accountId"], p["state"]

        if st == "submitted":
            rec = p["rec"]
            if str(o.get("status") or "").lower() not in TERMINAL_STATUSES:
                patch = {
                    "status": "submitted",
                    "submitted_at": rec.get("ts"),
                    "repo_url": rec.get("repo_url"),
                    "commit_sha": rec.get("commit_sha"),
                    "judge_score": rec.get("judge_score", o.get("judge_score")),
                }
                o.update(patch)
                _patch_board_order(board_path, slug, pid, patch)
                try:
                    subprocess.run(
                        [sys.executable, str(SCRIPT_DIR / "guardrails.py"), "release", f"deliver-{pid}", "--status", "submitted",
                         "--note", f"{o.get('agent', slug)} #{pid} HTTP{rec.get('submit_http')}"],
                        capture_output=True, text=True, timeout=15,
                    )
                except subprocess.TimeoutExpired:
                    pass
            submitted.append((slug, o.get("agent"), pid, o.get("price_usd", 0), rec.get("submit_http")))
            continue

        if st == "building":
            building.append((slug, o.get("agent"), pid, p.get("files")))
            continue

        pre = p["pre"]
        sha = str(pre.get("commit_sha") or "")
        sc = (pre.get("critic") or {}).get("score")
        http_c = pre.get("precheck_http")
        defs = pre.get("defects") or []

        if not pre.get("precheck_ok"):
            patch = {"last_precheck_sha": sha, "last_precheck_http": http_c, "last_precheck_score": sc}
            o.update(patch)
            _patch_board_order(board_path, slug, pid, patch)
            precheck_failed.append((slug, o.get("agent"), pid, http_c, sc, len(defs), sha[:8]))
            continue

        if o.get("status") == "approved_wait_submit" and o.get("approved_sha") == sha:
            already_approved.append((slug, o.get("agent"), pid, sha[:8]))
            continue

        if o.get("last_judge_failed_sha") == sha:
            judge_failed.append((slug, o.get("agent"), pid, sha[:8], o.get("last_judge_failures")))
            continue

        if args.dry_run or judged_this_run >= args.max_judge:
            building.append((slug, o.get("agent"), pid, f"READY_FOR_JUDGE(score={sc},sha={sha[:8]})"))
            continue

        judged_this_run += 1
        print(f">>> JUDGING {slug} #{pid} sha={sha[:10]} ...", flush=True)
        cmd = [sys.executable, str(SCRIPT_DIR / "judge_audit.py"), aid, "--pid", str(pid), "--docker-policy", args.docker_policy, "--approve"]
        rc, jout, jerr, timed_out = _run_judge_subprocess(cmd, max(30, int(args.judge_timeout)))
        if timed_out:
            jres = {"ok": False, "failures": [f"judge_timeout_after_{args.judge_timeout}s"]}
        else:
            try:
                jres = json.loads(jout)
            except Exception:
                jres = {"ok": False, "failures": [f"judge_parse_err rc={rc}: {(jout or jerr)[:250]}"]}

        if jres.get("ok") and jres.get("approved_written"):
            patch = {
                "status": "approved_wait_submit",
                "approved_sha": jres.get("commit_sha") or sha,
                "judge_score": jres.get("judge_score"),
                "report_sim": jres.get("report_sim"),
                "code_sim": jres.get("code_sim"),
                "repo_url": jres.get("repo_url"),
            }
            o.update(patch)
            _patch_board_order(board_path, slug, pid, patch)

            repo_name = str(o.get("repo_name") or f"task-{pid}")
            dir_name = str(o.get("dir_name") or repo_name)
            gh_user = str(o.get("github_user") or "").strip()
            gh_flag = f" --expected-gh-user {shlex.quote(gh_user)}" if gh_user else ""
            sub_prompt = (
                f"Host Judge audit passed for order #{pid} (commit `{o['approved_sha']}`). "
                f"Approval saved to `.secrets/judge_approval_{pid}.json`.\n"
                f"Submit with: `python3 scripts/deliver.py --creds .secrets/clawhunt.json --pid {pid} "
                f"--repo-dir work/{dir_name} --repo-name {repo_name} --payload work/payload_{pid}.json{gh_flag} --mode submit`"
            )
            send_res = wt.send_message(aid, sub_prompt, new_session=True)
            newly_approved.append((slug, o.get("agent"), pid, o.get("price_usd", 0), jres.get("judge_score"), bool(send_res.get("ok"))))
        else:
            fails = jres.get("failures") or []
            if not _is_transient_failure(fails):
                patch = {"last_judge_failed_sha": sha, "last_judge_failures": fails}
                o.update(patch)
                _patch_board_order(board_path, slug, pid, patch)
            judge_failed.append((slug, o.get("agent"), pid, sha[:8], fails))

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
