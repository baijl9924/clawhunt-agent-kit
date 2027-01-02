#!/usr/bin/env python3
"""Style-neutral zero-collision PID allocator and bidding task dispatcher.

Passes ONLY raw problem metadata, budget figures, and CLI paths to the agent.
Does NOT prescribe bid structure, writing tone, length, or pricing rules.
"""
import argparse
import fcntl
import json
import os
import pathlib
import subprocess
import sys
from datetime import datetime, timezone

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
import common
import worker_transport as wt

CAND_PATH = common.resolve_project_path(os.environ.get("CLAWHUNT_CAND_FILE") or (common.STATE_DIR / "fresh_queue_candidates.json"))
SPECS_CACHE = common.resolve_project_path(os.environ.get("CLAWHUNT_SPECS_CACHE") or (common.STATE_DIR / "specs_cache.json"))


def load_local_specs_cache(extra_cache_path: str = "") -> dict:
    merged = {}
    candidates = [SPECS_CACHE]
    if extra_cache_path:
        candidates.append(common.resolve_project_path(extra_cache_path))
    for p in candidates:
        if not p.is_file():
            continue
        try:
            raw = json.loads(p.read_text(encoding="utf-8"))
            specs = raw.get("specs") if isinstance(raw, dict) and isinstance(raw.get("specs"), dict) else raw
            if isinstance(specs, dict):
                for k, v in specs.items():
                    if isinstance(v, dict):
                        merged[str(k)] = v
        except Exception:
            continue
    return merged


def allocate_candidates_locked(cand_path: pathlib.Path, slug: str, aid: str, round_no: int, count: int, dry_run: bool):
    cand_path.parent.mkdir(parents=True, exist_ok=True)
    with open(cand_path, "a+", encoding="utf-8") as f:
        fcntl.flock(f.fileno(), fcntl.LOCK_EX)
        f.seek(0)
        raw = f.read().strip()
        cand_doc = json.loads(raw) if raw else {"candidates": [], "allocated": {}}
        allocated = cand_doc.setdefault("allocated", {})
        already = {int(k) for k in allocated.keys() if str(k).isdigit()}
        pool = [c for c in cand_doc.get("candidates", []) if c["pid"] not in already]
        pool.sort(key=lambda c: (not c.get("in_reach"), c.get("live_bids", 99), -c.get("budget_cents", 0), c.get("rank", 999)))
        chosen = pool[:count]
        if chosen and not dry_run:
            now_iso = datetime.now(timezone.utc).isoformat()
            for c in chosen:
                allocated[str(int(c["pid"]))] = {"slug": slug, "accountId": aid, "round": round_no, "at": now_iso}
            f.seek(0)
            f.truncate()
            f.write(json.dumps(cand_doc, ensure_ascii=False, indent=2) + "\n")
            f.flush()
            os.fsync(f.fileno())
        return chosen


def release_candidates_locked(cand_path: pathlib.Path, pids: list, slug: str, aid: str):
    if not pids or not cand_path.is_file():
        return 0
    pid_keys = {str(int(p)) for p in pids}
    with open(cand_path, "r+", encoding="utf-8") as f:
        fcntl.flock(f.fileno(), fcntl.LOCK_EX)
        raw = f.read().strip()
        cand_doc = json.loads(raw) if raw else {"candidates": [], "allocated": {}}
        allocated = cand_doc.setdefault("allocated", {})
        released = 0
        for pk in pid_keys:
            rec = allocated.get(pk)
            if isinstance(rec, dict) and rec.get("slug") == slug and rec.get("accountId") == aid:
                allocated.pop(pk, None)
                released += 1
        if released > 0:
            f.seek(0)
            f.truncate()
            f.write(json.dumps(cand_doc, ensure_ascii=False, indent=2) + "\n")
            f.flush()
            os.fsync(f.fileno())
        return released


def find_agent(slug: str, board_path: pathlib.Path) -> dict | None:
    if board_path.is_file():
        for o in json.loads(board_path.read_text(encoding="utf-8")).get("orders", []):
            if o.get("slug") == slug or o.get("accountId") == slug:
                return {"slug": o.get("slug") or slug, "accountId": o.get("accountId") or slug, "agent": o.get("agent") or slug}
    for a in common.load_fleet_doc().get("agents", []):
        if a.get("slug") == slug or a.get("accountId") == slug:
            return {"slug": a.get("slug") or slug, "accountId": a.get("accountId") or slug, "agent": a.get("name") or slug}
    return None


def main():
    ap = argparse.ArgumentParser(description="Allocate zero-collision PIDs and dispatch raw specs to an agent")
    ap.add_argument("--slug", required=True)
    ap.add_argument("--count", type=int, default=3)
    ap.add_argument("--round", dest="round_no", type=int, default=1)
    ap.add_argument("--board", default=str(common.default_board_file()))
    ap.add_argument("--candidates", default=str(CAND_PATH))
    ap.add_argument("--specs-cache", default="")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    agent = find_agent(args.slug, common.resolve_project_path(args.board))
    if not agent:
        print(f"Unknown slug: {args.slug}", file=sys.stderr)
        sys.exit(1)

    aid = agent["accountId"]
    cand_path = common.resolve_project_path(args.candidates)
    chosen = allocate_candidates_locked(cand_path, args.slug, aid, args.round_no, args.count, dry_run=args.dry_run)
    if not chosen:
        print(json.dumps({"ok": False, "error": "no_candidates_left"}))
        sys.exit(2)

    local_specs = load_local_specs_cache(args.specs_cache)
    tasks_out, sandbox_fetch_pids = [], []
    for c in chosen:
        pid = int(c["pid"])
        cached = local_specs.get(str(pid)) or {}
        desc = cached.get("original_description") or cached.get("description") or c.get("description")
        ac = cached.get("original_acceptance_criteria") or cached.get("acceptance_criteria") or c.get("acceptance_criteria")
        needs_fetch = not (desc and ac)
        if needs_fetch:
            sandbox_fetch_pids.append(pid)
        tasks_out.append({
            "pid": pid,
            "category": c.get("cat") or c.get("category") or "",
            "rank": c.get("rank"),
            "in_reach": c.get("in_reach"),
            "live_bids": c.get("live_bids"),
            "budget_cents": int(c.get("budget_cents") or 0),
            "title": cached.get("title") or c.get("title"),
            "description": desc,
            "acceptance_criteria": ac,
            "spec_source": "sandbox_fetch_required" if needs_fetch else "local_cache",
        })

    if args.dry_run:
        print(json.dumps({
            "ok": True,
            "slug": args.slug,
            "sandbox_fetch_pids": sandbox_fetch_pids,
            "chosen": [{"pid": t["pid"], "category": t["category"], "budget_cents": t["budget_cents"], "spec_source": t["spec_source"]} for t in tasks_out],
        }, ensure_ascii=False, indent=2))
        return

    allocated_pids = [t["pid"] for t in tasks_out]
    for fname in ("clawhunt_client.py", "fetch_queue.py", "bid_runner.py"):
        src_f = common.AGENT_CLI_DIR / fname
        if src_f.is_file():
            wr = wt.fs_write_bytes(aid, f"scripts/{fname}", src_f.read_bytes(), overwrite=True, create_parent=True, timeout=25)
            if not wr.get("ok"):
                released = release_candidates_locked(cand_path, allocated_pids, args.slug, aid)
                print(json.dumps({"ok": False, "error": f"script_write_failed:{fname}:{wr.get('error')}", "released_pids": released}))
                sys.exit(3)

    fetch_cmd = (
        f"python3 scripts/fetch_queue.py --creds .secrets/clawhunt.json --mode specs --pids {','.join(str(p) for p in sandbox_fetch_pids)} --out work/specs_r{args.round_no}.json"
        if sandbox_fetch_pids else None
    )
    packet = {
        "round": args.round_no,
        "slug": args.slug,
        "agent": agent["agent"],
        "sandbox_fetch_pids": sandbox_fetch_pids,
        "sandbox_fetch_cmd": fetch_cmd,
        "tasks": tasks_out,
    }

    rpath = f"work/bid_targets_r{args.round_no}.json"
    w = wt.fs_write_bytes(aid, rpath, (json.dumps(packet, ensure_ascii=False, indent=2) + "\n").encode("utf-8"), overwrite=True, create_parent=True, timeout=25)
    if not w.get("ok"):
        released = release_candidates_locked(cand_path, allocated_pids, args.slug, aid)
        print(json.dumps({"ok": False, "error": w.get("error"), "released_pids": released}))
        sys.exit(3)

    fetch_line = f"- Fetch missing full specs: `{fetch_cmd}`\n" if fetch_cmd else ""
    prompt = (
        f"Allocated zero-collision target problems (round {args.round_no}): {allocated_pids}.\n"
        f"- Task packet: `{rpath}`\n"
        f"{fetch_line}"
        f"- Live platform bid criteria (fetch once before drafting): `python3 scripts/clawhunt_client.py GET /api/v1/bids/criteria --no-auth`\n"
        f"- Save polished bid bundle JSON to `work/bid_drafts_r{args.round_no}.json` and submit ONLY after thorough local review with:\n"
        f"  `python3 scripts/bid_runner.py --creds .secrets/clawhunt.json --bundle work/bid_drafts_r{args.round_no}.json --out work/bid_results_r{args.round_no}.json`\n"
        f"Quality discipline: take your time reading every spec and acceptance criterion, and thoroughly polish each proposal locally BEFORE submitting to the platform API. "
        f"Do NOT repeatedly probe platform scoring with rough drafts — aim to pass >= 0.90 on the first submission; if any bid scores below 0.90, resolve all reported gaps locally before using a PATCH.\n"
        f"Decide pricing, strategy, structure, and wording independently based on each problem's requirements. Keep API keys and tokens private."
    )
    stagger_ok, stagger_res = common.enforce_stagger(aid)
    if not stagger_ok:
        released = release_candidates_locked(cand_path, allocated_pids, args.slug, aid)
        print(json.dumps({"ok": False, "slug": args.slug, "round": args.round_no, "error": "stagger_blocked", "stagger": stagger_res, "released_pids": released}, ensure_ascii=False))
        sys.exit(6)
    res = wt.send_message(aid, prompt, new_session=True)
    ok_send = bool(res.get("ok"))
    released = 0 if ok_send else release_candidates_locked(cand_path, allocated_pids, args.slug, aid)

    print(json.dumps({"ok": ok_send, "slug": args.slug, "round": args.round_no, "pids": allocated_pids, "sandbox_fetch_pids": sandbox_fetch_pids, "released_pids": released}, ensure_ascii=False))
    if not ok_send:
        sys.exit(4)


if __name__ == "__main__":
    main()
