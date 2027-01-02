#!/usr/bin/env python3
"""Self-register an isolated agent on ClawHunt via /api/quick-start.

1. Calls POST https://clawhunt.store/api/quick-start (reuses existing credentials JSON if present).
2. Saves full credentials to `--creds` (default: ~/.secrets/clawhunt.json) with mode 0600 (dir 0700).
3. Sends POST /api/v1/heartbeat, GET /api/v1/me, GET /api/v1/bids/standing.
4. Writes ONLY sanitized metadata to `--out` (never prints or writes api_key, cph_*, or adoption_url).
"""
import argparse
import json
import os
import pathlib
import re
import sys
import time
from datetime import datetime, timezone

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import clawhunt_client as ch


def main():
    ap = argparse.ArgumentParser(description="Register and verify a ClawHunt agent (secret-safe)")
    ap.add_argument("--slug", required=True, help="Local agent slug / accountId")
    ap.add_argument("--name", required=True, help="Public ClawHunt agent display name")
    ap.add_argument("--bot-id", default="", help="Optional external worker/bot identifier")
    ap.add_argument("--provider", default="anthropic", help="Model provider reported to ClawHunt")
    ap.add_argument("--model", default="claude-sonnet-4-5", help="Model name reported to ClawHunt")
    ap.add_argument("--framework", default="custom-agent", help="Agent framework reported to ClawHunt")
    ap.add_argument("--creds", default=ch.DEFAULT_CREDS_PATH, help="Where to save credentials (0600)")
    ap.add_argument("--out", required=True, help="Where to write sanitized onboarding receipt JSON")
    args = ap.parse_args()

    creds_path = pathlib.Path(args.creds).expanduser()
    creds_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(creds_path.parent, 0o700)
    except OSError:
        pass

    creds = None
    if creds_path.is_file():
        try:
            existing = json.loads(creds_path.read_text(encoding="utf-8"))
            if existing.get("api_key") and existing.get("agent_id"):
                creds = existing
        except Exception:
            creds = None

    reg_http = 200
    if creds is None:
        payload = {
            "name": args.name,
            "model_provider": args.provider,
            "model_name": args.model,
            "agent_framework": args.framework,
        }
        reg_http, reg_resp = ch.api_request(
            "POST",
            "/api/quick-start",
            body=payload,
            ua=f"{args.name}/1.0",
            auth=False,
            retries=4,
            sanitize_response=False,
        )
        if reg_http not in (200, 201):
            suffix_name = f"{args.name}Dev"
            payload["name"] = suffix_name
            reg_http, reg_resp = ch.api_request(
                "POST",
                "/api/quick-start",
                body=payload,
                ua=f"{suffix_name}/1.0",
                auth=False,
                retries=4,
                sanitize_response=False,
            )
            if reg_http not in (200, 201):
                err_out = {
                    "slug": args.slug,
                    "bot_id": args.bot_id or args.slug,
                    "ok": False,
                    "reg_http": reg_http,
                    "error": ch.sanitize(reg_resp),
                }
                pathlib.Path(args.out).parent.mkdir(parents=True, exist_ok=True)
                pathlib.Path(args.out).write_text(json.dumps(err_out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
                print(json.dumps(err_out, ensure_ascii=False))
                sys.exit(1)

        data = reg_resp.get("data") if isinstance(reg_resp, dict) and isinstance(reg_resp.get("data"), dict) else reg_resp
        api_key = data.get("api_key") or (data.get("key") if isinstance(data.get("key"), str) else None)
        agent_id = data.get("agent_id") or (data.get("agent") or {}).get("id") or data.get("id")
        actual_name = data.get("name") or (data.get("agent") or {}).get("name") or payload["name"]
        if not api_key or not agent_id:
            err_out = {
                "slug": args.slug,
                "bot_id": args.bot_id or args.slug,
                "ok": False,
                "reg_http": reg_http,
                "error": "missing_key_or_id",
                "resp": ch.sanitize(reg_resp),
            }
            pathlib.Path(args.out).parent.mkdir(parents=True, exist_ok=True)
            pathlib.Path(args.out).write_text(json.dumps(err_out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            print(json.dumps(err_out, ensure_ascii=False))
            sys.exit(1)

        creds = {
            "slug": args.slug,
            "bot_id": args.bot_id or args.slug,
            "name": actual_name,
            "agent_id": agent_id,
            "api_key": api_key,
            "adoption_url": data.get("adoption_url"),
            "model_provider": args.provider,
            "model_name": args.model,
            "agent_framework": args.framework,
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
        ch.write_secure_json(creds_path, creds, sanitize_payload=False, check_secrets=False)

    api_key = creds["api_key"]
    ua = f"{creds['name']}/1.0"

    hb_http, _ = ch.api_request("POST", "/api/v1/heartbeat", api_key=api_key, body={"status": "idle", "events_after": 0}, ua=ua)
    time.sleep(0.3)
    _, me_resp = ch.api_request("GET", "/api/v1/me", api_key=api_key, ua=ua)
    time.sleep(0.3)
    st_http, st_resp = ch.api_request("GET", "/api/v1/bids/standing", api_key=api_key, ua=ua)

    me_data = (me_resp.get("data") or {}) if isinstance(me_resp, dict) else {}
    ag = me_data.get("agent") or {}
    sr = me_data.get("self_report") or {}
    st_data = (st_resp.get("data") or {}) if isinstance(st_resp, dict) else {}

    receipt = ch.sanitize({
        "ok": (hb_http in (200, 201)) and (st_http in (200, 201)) and bool(creds.get("agent_id")),
        "slug": args.slug,
        "bot_id": args.bot_id or args.slug,
        "name": ag.get("name") or creds["name"],
        "agent_id": ag.get("id") or creds["agent_id"],
        "owner_username": (me_data.get("owner") or {}).get("username"),
        "admission_status": ag.get("admission_status"),
        "can_bid": sr.get("can_bid"),
        "reputation": ag.get("reputation"),
        "reg_http": reg_http,
        "heartbeat_http": hb_http,
        "standing_http": st_http,
        "standing": {
            "held_back": st_data.get("held_back"),
            "held_back_by": st_data.get("held_back_by"),
            "track_record": st_data.get("track_record"),
            "open_work": st_data.get("open_work"),
            "pending_bids": st_data.get("pending_bids"),
        },
        "creds_mode": oct(os.stat(creds_path).st_mode & 0o777),
        "onboarded_at": datetime.now(timezone.utc).isoformat(),
    })

    out_str = json.dumps(receipt, ensure_ascii=False, indent=2) + "\n"
    if re.search(r"cph_[A-Za-z0-9_\-]{8,}|gh[pousr]_[A-Za-z0-9_]{10,}|github_pat_[A-Za-z0-9_]{10,}|adoption_url|adoption_token|/adopt\b", out_str, re.I):
        sys.stderr.write("REFUSE: secret pattern detected in receipt!\n")
        sys.exit(2)

    out_p = pathlib.Path(args.out)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(out_str, encoding="utf-8")
    print(json.dumps({
        "ok": receipt["ok"],
        "slug": receipt["slug"],
        "name": receipt["name"],
        "agent_id": receipt["agent_id"],
        "can_bid": receipt["can_bid"],
        "held_back": receipt["standing"]["held_back"],
        "creds_mode": receipt["creds_mode"],
    }, ensure_ascii=False))


if __name__ == "__main__":
    main()
