#!/usr/bin/env python3
"""Style-neutral auditor for agent bid drafts (`work/bid_drafts_r{round}.json`)."""
import argparse
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
import common
import worker_transport as wt


def main():
    ap = argparse.ArgumentParser(description="Audit an agent's bid drafts for API schema, secret safety, and cross-account dedup")
    ap.add_argument("--slug", required=True)
    ap.add_argument("--round", dest="round_no", type=int, default=1)
    ap.add_argument("--fleet", default=str(common.default_fleet_file()))
    ap.add_argument("--board", default=str(common.default_board_file()))
    ap.add_argument("--candidates", default=str(common.resolve_project_path(os.environ.get("CLAWHUNT_CAND_FILE") or (common.STATE_DIR / "fresh_queue_candidates.json"))))
    ap.add_argument("--commit", action="store_true", help="Commit cross-account similarity fingerprints if all drafts pass")
    args = ap.parse_args()

    aid = None
    fleet_path = common.resolve_project_path(args.fleet)
    for a in common.load_fleet_doc(fleet_path).get("agents", []):
        if isinstance(a, dict) and (a.get("slug") == args.slug or a.get("accountId") == args.slug):
            aid = a.get("accountId") or args.slug
            break
    if not aid:
        board_path = common.resolve_project_path(args.board)
        if board_path.is_file():
            for o in json.loads(board_path.read_text(encoding="utf-8")).get("orders", []):
                if o.get("slug") == args.slug or o.get("accountId") == args.slug:
                    aid = o.get("accountId") or args.slug
                    break
    aid = aid or args.slug

    cand_path = common.resolve_project_path(args.candidates)
    cands = {}
    if cand_path.is_file():
        for c in json.loads(cand_path.read_text(encoding="utf-8")).get("candidates", []):
            cands[int(c["pid"])] = c

    r_dr = wt.fs_read_bytes(aid, f"work/bid_drafts_r{args.round_no}.json", timeout=20)
    if not r_dr.get("ok"):
        print(json.dumps({"ok": False, "error": "missing_bid_drafts", "rpc_err": r_dr.get("error")}))
        sys.exit(2)
    bundle = json.loads(r_dr["raw_bytes"].decode("utf-8", "replace"))
    drafts = bundle.get("drafts") if isinstance(bundle, dict) else bundle
    if not isinstance(drafts, list) or not drafts:
        print(json.dumps({"ok": False, "error": "empty_drafts"}))
        sys.exit(3)

    td = pathlib.Path(tempfile.mkdtemp(prefix=f"bid_audit_{args.slug}_"))
    results = []
    all_ok = True
    try:
        for obj in drafts:
            pid = int(obj.get("pid", 0))
            bc = int((cands.get(pid) or {}).get("budget_cents") or 0)
            fp = td / f"bid_{pid}.json"
            fp.write_text(json.dumps(obj, ensure_ascii=False, indent=2), encoding="utf-8")
            cmd = [sys.executable, str(SCRIPT_DIR / "guardrails.py"), "check-bid", str(fp), "--owner", aid]
            if bc > 0:
                cmd += ["--budget-cents", str(bc)]
            if args.commit:
                cmd += ["--commit"]
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            try:
                res = json.loads(p.stdout)
            except Exception:
                res = {"ok": False, "raw": (p.stdout or p.stderr)[:300]}
            if not res.get("ok"):
                all_ok = False
            results.append(res)
        print(json.dumps({"ok": all_ok, "slug": args.slug, "accountId": aid, "round": args.round_no, "count": len(results), "results": results}, ensure_ascii=False, indent=2))
        sys.exit(0 if all_ok else 4)
    finally:
        shutil.rmtree(td, ignore_errors=True)


if __name__ == "__main__":
    main()
