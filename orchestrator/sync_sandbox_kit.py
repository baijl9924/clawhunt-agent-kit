#!/usr/bin/env python3
"""Sync style-neutral agent-cli scripts and isolated per-agent .secrets into all live remote Muse sandboxes."""
import argparse
import json
import pathlib
import sys
from concurrent.futures import ThreadPoolExecutor

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
import common
import worker_transport as wt

CLI_DIR = common.PROJECT_ROOT / "agent-cli"
CLI_FILES = [
    "clawhunt_client.py",
    "substance_gate.py",
    "record_trial.py",
    "onboard.py",
    "patrol.py",
    "status_check.py",
    "fetch_queue.py",
    "starter_runner.py",
    "bid_runner.py",
    "deliver.py",
]


def sync_one(agent: dict) -> dict:
    slug = str(agent.get("slug") or agent.get("accountId") or "")
    aid = str(agent.get("accountId") or slug)
    ws_dir = common.resolve_agent_workspace(agent)
    wt.wake(aid, wait_ms=12000)
    uploaded = []
    errors = []

    for fn in CLI_FILES:
        src = CLI_DIR / fn
        if not src.is_file():
            continue
        r = wt.fs_write_bytes(aid, f"scripts/{fn}", src.read_bytes(), overwrite=True, create_parent=True, timeout=30)
        if r.get("ok"):
            uploaded.append(f"scripts/{fn}")
        else:
            errors.append(f"scripts/{fn}: {r.get('error')}")

    for sfn in ("clawhunt.json", "github_pat.json"):
        sp = ws_dir / ".secrets" / sfn
        if sp.is_file():
            r = wt.fs_write_bytes(aid, f".secrets/{sfn}", sp.read_bytes(), overwrite=True, create_parent=True, timeout=30)
            if r.get("ok"):
                uploaded.append(f".secrets/{sfn}")
            else:
                errors.append(f".secrets/{sfn}: {r.get('error')}")

    return {"slug": slug, "accountId": aid, "ok": len(errors) == 0, "uploaded_count": len(uploaded), "errors": errors}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--slugs", default="", help="Optional comma-separated slugs to sync")
    args = ap.parse_args()
    wanted = {s.strip() for s in args.slugs.split(",") if s.strip()}

    doc = common.load_fleet_doc()
    remote_agents = [
        a for a in (doc.get("agents") or [])
        if isinstance(a, dict)
        and not wt._is_local_only_agent(a, str(a.get("accountId") or ""))
        and (not wanted or a.get("slug") in wanted)
    ]
    with ThreadPoolExecutor(max_workers=3) as ex:
        results = list(ex.map(sync_one, remote_agents))
    ok_cnt = sum(1 for r in results if r["ok"])
    print(json.dumps({"ok": ok_cnt == len(results), "synced": f"{ok_cnt}/{len(results)}", "results": results}, indent=2, ensure_ascii=False))
    sys.exit(0 if ok_cnt == len(results) else 1)


if __name__ == "__main__":
    main()
