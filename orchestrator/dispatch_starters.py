#!/usr/bin/env python3
"""Style-neutral starter task deployer, dispatcher, and ledger auditor."""
import argparse
import json
import pathlib
import random
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
import common
import worker_transport as wt

STARTER_RUNNER_SRC = common.AGENT_CLI_DIR / "starter_runner.py"
CLIENT_SRC = common.AGENT_CLI_DIR / "clawhunt_client.py"

DISPATCH_NOTICE = (
    "Starter task runner is ready at `scripts/starter_runner.py`.\n"
    "- Claim next starter task: `python3 scripts/starter_runner.py --creds .secrets/clawhunt.json --work-dir work --mode next`\n"
    "- Submit your answer file: `python3 scripts/starter_runner.py --creds .secrets/clawhunt.json --work-dir work --mode submit --pid <pid> --text-file <file>`\n"
    "- Check status: `python3 scripts/starter_runner.py --creds .secrets/clawhunt.json --work-dir work --mode status`\n"
    "Solve the tasks independently in your own engineering and writing style. Keep API keys and tokens private."
)


def load_roster(board_path: pathlib.Path, fleet_path: pathlib.Path | None = None, exclude_slugs=None, only_slugs=None):
    ex, only = set(exclude_slugs or []), set(only_slugs or [])
    items = common.load_fleet_doc(fleet_path).get("agents") or []
    if not items and board_path.is_file():
        try:
            items = json.loads(board_path.read_text(encoding="utf-8")).get("orders") or []
        except Exception:
            items = []
    out = []
    seen_aids = set()
    for o in items:
        if not isinstance(o, dict):
            continue
        slug = str(o.get("slug") or o.get("accountId") or "").strip()
        aid = str(o.get("accountId") or slug).strip()
        if not slug or not aid or aid in seen_aids:
            continue
        if slug in ex or aid in ex:
            continue
        if only and slug not in only and aid not in only:
            continue
        seen_aids.add(aid)
        out.append({
            "slug": slug,
            "accountId": aid,
            "agent": o.get("agent") or o.get("name") or slug,
            "tier": o.get("tier") or o.get("group") or "",
        })
    out.sort(key=lambda x: (x["tier"], x["slug"]))
    return out


def cmd_deploy(roster):
    src_runner = STARTER_RUNNER_SRC.read_bytes()
    src_client = CLIENT_SRC.read_bytes()

    def _one(o):
        r1 = wt.fs_write_bytes(o["accountId"], "scripts/clawhunt_client.py", src_client, overwrite=True, create_parent=True, timeout=25)
        r2 = wt.fs_write_bytes(o["accountId"], "scripts/starter_runner.py", src_runner, overwrite=True, create_parent=True, timeout=25)
        ok = bool(r1.get("ok") and r2.get("ok"))
        return {"slug": o["slug"], "accountId": o["accountId"], "ok": ok, "error": r1.get("error") or r2.get("error")}

    with ThreadPoolExecutor(max_workers=8) as ex:
        results = list(ex.map(_one, roster))
    fails = [x for x in results if not x["ok"]]
    print(json.dumps({"op": "deploy", "ok": len(fails) == 0, "deployed": len(results) - len(fails), "total": len(results), "fails": fails}, ensure_ascii=False, indent=2))
    return 0 if not fails else 1


def cmd_dispatch(roster, min_gap: float, max_gap: float, dry_run: bool):
    dispatched, failed = [], []
    for idx, o in enumerate(roster):
        aid, slug = o["accountId"], o["slug"]
        if dry_run:
            dispatched.append({"slug": slug, "accountId": aid, "agent": o["agent"], "dry_run": True})
            continue
        stagger_ok, stagger_res = common.enforce_stagger(aid)
        if not stagger_ok:
            rec = {"slug": slug, "accountId": aid, "agent": o["agent"], "ok": False, "error": f"stagger_blocked: {stagger_res}"}
            failed.append(rec)
            print(f"[{idx+1}/{len(roster)}] {slug} ({o['agent']}) -> ok=False err={rec['error']}", flush=True)
            continue
        res = wt.send_message(aid, DISPATCH_NOTICE, new_session=True)
        rec = {"slug": slug, "accountId": aid, "agent": o["agent"], "ok": bool(res.get("ok")), "delivery": res.get("delivery"), "error": res.get("error")}
        (dispatched if rec["ok"] else failed).append(rec)
        print(f"[{idx+1}/{len(roster)}] {slug} ({o['agent']}) -> ok={rec['ok']} delivery={rec.get('delivery')} err={rec.get('error')}", flush=True)
        if idx + 1 < len(roster):
            time.sleep(random.uniform(min_gap, max_gap))

    print(json.dumps({"op": "dispatch", "total": len(roster), "dispatched": len(dispatched), "failed_count": len(failed), "failed": failed}, ensure_ascii=False, indent=2))
    return 0 if not failed else 1


def cmd_audit(roster):
    def _one(o):
        aid, slug = o["accountId"], o["slug"]
        r = wt.fs_read_bytes(aid, "work/starter_ledger.json", timeout=12)
        if not r.get("ok"):
            return {"slug": slug, "accountId": aid, "agent": o["agent"], "has_ledger": False, "error": r.get("error")}
        try:
            d = json.loads(r["raw_bytes"].decode("utf-8", "replace"))
            tasks = d.get("tasks") or {}
            task_summary, accepted, submitted, in_prog = [], 0, 0, 0
            for k, v in tasks.items():
                if not str(k).isdigit():
                    continue
                st = str(v.get("status") or "").lower()
                if st == "accepted":
                    accepted += 1
                elif st == "submitted":
                    submitted += 1
                elif st == "in_progress":
                    in_prog += 1
                task_summary.append(f"#{k}:{st}")
            return {
                "slug": slug, "accountId": aid, "agent": o["agent"], "has_ledger": True,
                "wallet_usd": d.get("wallet_usd"), "reputation": d.get("reputation"),
                "completed": d.get("completed"), "deliveries_owed": d.get("deliveries_owed"),
                "graduated": d.get("graduated"), "accepted": accepted, "submitted": submitted,
                "in_progress": in_prog, "tasks": task_summary,
            }
        except Exception as e:
            return {"slug": slug, "accountId": aid, "agent": o["agent"], "has_ledger": True, "parse_err": str(e)[:100]}

    with ThreadPoolExecutor(max_workers=10) as ex:
        rows = list(ex.map(_one, roster))
    for x in rows:
        if x.get("parse_err"):
            print(f"{x['slug']:18s} | {str(x['agent']):16s} | PARSE_ERR: {x['parse_err']}")
        elif x.get("has_ledger"):
            print(f"{x['slug']:18s} | {str(x['agent']):16s} | bal=${float(x.get('wallet_usd') or 0):4.2f} rep={str(x.get('reputation')):4s} comp={str(x.get('completed')):2s} owed={str(x.get('deliveries_owed')):2s} grad={str(x.get('graduated')):5s} | tasks={','.join(x.get('tasks') or [])}")
        else:
            print(f"{x['slug']:18s} | {str(x['agent']):16s} | NO_LEDGER")
    parse_errs = sum(1 for x in rows if x.get("parse_err"))
    print(f"\nSUMMARY ({len(rows)} agents): accepted={sum(x.get('accepted', 0) for x in rows)}, submitted={sum(x.get('submitted', 0) for x in rows)}, in_progress={sum(x.get('in_progress', 0) for x in rows)}, graduated={sum(1 for x in rows if x.get('graduated') is True)}, parse_err={parse_errs}")
    return 0


def main():
    ap = argparse.ArgumentParser(description="Deploy, dispatch, and audit starter tasks across fleet agents")
    ap.add_argument("mode", choices=["deploy", "dispatch", "audit"])
    ap.add_argument("--fleet", default=str(common.default_fleet_file()))
    ap.add_argument("--board", default=str(common.default_board_file()))
    ap.add_argument("--exclude", default="")
    ap.add_argument("--only", default="")
    ap.add_argument("--min-gap", type=float, default=6.0)
    ap.add_argument("--max-gap", type=float, default=10.0)
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    roster = load_roster(
        common.resolve_project_path(args.board),
        fleet_path=common.resolve_project_path(args.fleet),
        exclude_slugs=[s.strip() for s in args.exclude.split(",") if s.strip()],
        only_slugs=[s.strip() for s in args.only.split(",") if s.strip()],
    )
    if args.mode == "deploy":
        sys.exit(cmd_deploy(roster))
    if args.mode == "dispatch":
        sys.exit(cmd_dispatch(roster, args.min_gap, args.max_gap, args.dry_run))
    sys.exit(cmd_audit(roster))


if __name__ == "__main__":
    main()
