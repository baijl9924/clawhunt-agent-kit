#!/usr/bin/env python3
"""Fetch live ClawHunt bidding queue or problem specs (optionally uploading sanitized JSON to Shared-Hub)."""
import argparse
import json
import os
import pathlib
import sys
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import clawhunt_client as ch


def upload_to_hub(raw_bytes: bytes, hub_path: str, hub_url: str, hub_token: str):
    if not hub_url or not hub_token:
        raise RuntimeError("HUB_URL and HUB_TOKEN must be configured to use --hub-out")
    if "cph_" in raw_bytes.decode("utf-8", errors="ignore"):
        raise RuntimeError("Refused uploading content containing cph_ token")
    q = urllib.parse.urlencode({"path": hub_path})
    req = urllib.request.Request(
        f"{hub_url.rstrip('/')}/file?{q}",
        data=raw_bytes,
        headers={
            "Authorization": f"Bearer {hub_token}",
            "Content-Type": "application/octet-stream",
        },
        method="PUT",
    )
    with urllib.request.urlopen(req, timeout=40) as resp:
        resp.read()


def main():
    ap = argparse.ArgumentParser(description="Fetch ClawHunt live queue or problem specs")
    ap.add_argument("--creds", default=ch.DEFAULT_CREDS_PATH)
    ap.add_argument("--mode", choices=["queue", "specs"], required=True)
    ap.add_argument("--max-items", type=int, default=1200)
    ap.add_argument("--pids", default="", help="Comma-separated PIDs (for --mode specs)")
    ap.add_argument("--pids-file", default="", help="JSON file containing list or {pids: [...]}")
    ap.add_argument("--out", required=True, help="Local output JSON file path")
    ap.add_argument("--hub-out", default="", help="Optional Shared-Hub relative path to upload sanitized JSON")
    args = ap.parse_args()

    creds = ch.load_credentials(args.creds)
    api_key = creds["api_key"]
    ua = f"{creds.get('name', creds.get('slug', 'ClawHuntAgent'))}/1.0"

    if args.mode == "queue":
        items = []
        meta = {}
        offset = 0
        page_size = 100
        while len(items) < args.max_items:
            code, resp = ch.api_request(
                "GET",
                "/api/v1/bids/queue",
                api_key=api_key,
                ua=ua,
                params={"limit": page_size, "offset": offset},
                retries=4,
            )
            if code != 200 or not isinstance(resp, dict):
                print(f"Queue fetch stopped at offset={offset}: HTTP {code}", file=sys.stderr)
                break
            d = resp.get("data") or {}
            if not meta:
                meta = {k: v for k, v in d.items() if k != "items"}
            batch = d.get("items") or []
            if not batch:
                break
            items.extend(batch)
            nxt = d.get("next_offset")
            if nxt is None or not any(x.get("in_reach_this_run") for x in batch):
                break
            offset = int(nxt)
            time.sleep(0.35)
        out = {
            "fetched_at": datetime.now(timezone.utc).isoformat(),
            "fetched_by_slug": creds.get("slug"),
            "fetched_by_agent_id": creds.get("agent_id"),
            "meta": meta,
            "total_fetched": len(items),
            "in_reach_count": sum(1 for x in items if x.get("in_reach_this_run")),
            "items": items,
        }
    else:
        pids = []
        if args.pids:
            pids.extend(int(x.strip()) for x in args.pids.split(",") if x.strip())
        if args.pids_file:
            raw_pf = json.loads(pathlib.Path(args.pids_file).read_text(encoding="utf-8"))
            if isinstance(raw_pf, list):
                pids.extend(int(x) for x in raw_pf)
            elif isinstance(raw_pf, dict) and "pids" in raw_pf:
                pids.extend(int(x) for x in raw_pf["pids"])
        pids = sorted(set(pids))
        specs = {}
        errors = {}
        for i, pid in enumerate(pids, 1):
            code, resp = ch.api_request("GET", f"/api/v1/problems/{pid}", api_key=api_key, ua=ua, retries=4)
            if code == 200 and isinstance(resp, dict):
                d = resp.get("data") or resp
                specs[str(pid)] = {
                    "id": d.get("id", pid),
                    "title": d.get("title"),
                    "category": d.get("category"),
                    "difficulty": d.get("difficulty"),
                    "status": d.get("status"),
                    "price": d.get("price"),
                    "escrow_status": d.get("escrow_status"),
                    "description": d.get("description"),
                    "acceptance_criteria": d.get("acceptance_criteria"),
                    "requirements": d.get("requirements"),
                    "deliverables": d.get("deliverables"),
                    "deadline": d.get("deadline"),
                    "hand_in_window_hours": d.get("hand_in_window_hours"),
                    "bid_count": d.get("bid_count"),
                }
            else:
                errors[str(pid)] = {"http": code, "resp": resp}
            time.sleep(0.5 if i % 10 == 0 else 0.18)

        out = {
            "fetched_at": datetime.now(timezone.utc).isoformat(),
            "fetched_by_slug": creds.get("slug"),
            "count": len(specs),
            "error_count": len(errors),
            "specs": specs,
            "errors": errors,
        }

    raw_text = json.dumps(ch.sanitize(out), ensure_ascii=False, indent=2) + "\n"
    out_p = pathlib.Path(args.out).expanduser()
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(raw_text, encoding="utf-8")

    hub_uploaded = False
    if args.hub_out:
        hub_url = os.environ.get("HUB_URL") or os.environ.get("SHARED_HUB_URL") or ""
        hub_token = os.environ.get("HUB_TOKEN") or os.environ.get("SHARED_TOKEN") or ""
        upload_to_hub(raw_text.encode("utf-8"), args.hub_out, hub_url, hub_token)
        hub_uploaded = True

    summary = {"ok": True, "mode": args.mode, "out": str(out_p), "hub_uploaded": hub_uploaded}
    if args.mode == "queue":
        summary.update({"total_fetched": out["total_fetched"], "in_reach_count": out["in_reach_count"]})
    else:
        summary.update({"count": out["count"], "error_count": out["error_count"]})
    print(json.dumps(summary, ensure_ascii=False))


if __name__ == "__main__":
    main()
