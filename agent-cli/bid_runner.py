#!/usr/bin/env python3
"""Submit (POST) or update (PATCH) ClawHunt bids and record sanitized instant_review feedback."""
import argparse
import hashlib
import json
import pathlib
import re
import sys
import time
from datetime import datetime, timezone

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import clawhunt_client as ch


def payload_digest(obj: dict) -> str:
    canonical = {
        "pid": int(obj["pid"]),
        "amount": int(obj["amount"]),
        "est": obj["est"],
        "message": obj["message"],
        "proposal": obj["proposal"],
        "scope": obj["scope"],
    }
    return hashlib.sha256(json.dumps(canonical, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()


def parse_ir(resp: dict):
    data = (resp.get("data") or {}) if isinstance(resp, dict) else {}
    ir = data.get("instant_review") or {}
    checks, crits, actions, weakest = {}, {}, {}, {}
    for c in (ir.get("checks") or []):
        if not isinstance(c, dict):
            continue
        cid = str(c.get("id", ""))
        if cid.startswith("criterion_"):
            crits[cid] = c.get("probability")
        elif cid:
            checks[cid] = c.get("probability")
        if c.get("action"):
            actions[cid] = c.get("action")
        if c.get("weakest"):
            weakest[cid] = c.get("weakest")
    bid_obj = data.get("bid") if isinstance(data.get("bid"), dict) else {}
    bid_id = data.get("bid_id") or bid_obj.get("id") or data.get("id")
    return {
        "bid_id": bid_id,
        "ir_status": ir.get("status"),
        "edits_left": data.get("edits_remaining", data.get("edits_left", bid_obj.get("edits_remaining"))),
        "held_back": (data.get("selection") or {}).get("held_back"),
        "held_back_by": (data.get("selection") or {}).get("held_back_by"),
        "checks": checks,
        "min_check": min([v for v in checks.values() if isinstance(v, (int, float))], default=None),
        "crit_min": min([v for v in crits.values() if isinstance(v, (int, float))], default=None),
        "crits": crits,
        "actions": actions,
        "weakest": weakest,
    }


def main():
    ap = argparse.ArgumentParser(description="Submit or refine ClawHunt bids from a bundle JSON")
    ap.add_argument("--creds", default=ch.DEFAULT_CREDS_PATH)
    ap.add_argument("--state", default=str(pathlib.Path.home() / ".secrets" / "clawhunt_bids_state.json"))
    ap.add_argument("--bundle", required=True, help="JSON file containing {drafts: [...]} or list of bid drafts")
    ap.add_argument("--out", required=True, help="Sanitized results JSON output path")
    ap.add_argument("--pids", default="", help="Optional comma-separated subset of PIDs to act on")
    ap.add_argument("--forbidden-tokens", default="", help="Comma-separated identity tokens to reject before posting")
    ap.add_argument("--only-new", action="store_true")
    ap.add_argument("--only-patch", action="store_true")
    ap.add_argument("--target-score", type=float, default=0.9, help="Allow PATCH refinement until min_check & crit_min >= target_score (hard floor: 0.90)")
    ap.add_argument("--patch-cooldown-sec", type=int, default=120, help="Minimum seconds between PATCH revisions on the same PID (hard floor: 120s)")
    ap.add_argument("--force-patch", action="store_true", help="Deprecated: ignored once bid reaches >= 0.90 floor")
    args = ap.parse_args()
    args.target_score = max(0.90, float(args.target_score))
    args.patch_cooldown_sec = max(120, int(args.patch_cooldown_sec))

    creds = ch.load_credentials(args.creds)
    api_key = creds["api_key"]
    slug = creds.get("slug", "unknown")
    agent_name = creds.get("name", slug)
    ua = f"{agent_name}/1.0"

    state_path = pathlib.Path(args.state).expanduser()
    state = json.loads(state_path.read_text(encoding="utf-8")) if state_path.is_file() else {"bids": {}}

    bundle = json.loads(pathlib.Path(args.bundle).read_text(encoding="utf-8"))
    drafts = bundle.get("drafts") if isinstance(bundle, dict) else bundle
    pid_filter = {int(x) for x in args.pids.split(",") if x.strip()} if args.pids else None
    forbidden_patterns = ch.build_forbidden_patterns(args.forbidden_tokens)

    hb_code, _ = ch.api_request("POST", "/api/v1/heartbeat", api_key=api_key, body={"status": "idle", "events_after": 0}, ua=ua, timeout=25)

    acted = 0
    for obj in drafts:
        pid = int(obj["pid"])
        if pid_filter and pid not in pid_filter:
            continue

        raw_check = json.dumps(obj, ensure_ascii=False)
        hit = next((lbl for lbl, pat in forbidden_patterns if pat.search(raw_check)), None)
        if hit:
            state["bids"][str(pid)] = {"pid": pid, "error": f"REFUSED_FORBIDDEN_PATTERN:{hit}"}
            continue

        scope_obj = obj.get("scope") if isinstance(obj.get("scope"), dict) else {}
        if (
            int(obj.get("amount") or 0) <= 0
            or not str(obj.get("est") or "").strip()
            or not str(obj.get("message") or "").strip()
            or not str(obj.get("proposal") or "").strip()
            or not str(scope_obj.get("deliverables") or "").strip()
            or not str(scope_obj.get("timeline") or "").strip()
            or not str(scope_obj.get("evidence") or "").strip()
        ):
            state["bids"][str(pid)] = {"pid": pid, "error": "REFUSED_INCOMPLETE_DRAFT_FIELDS"}
            continue

        dig = payload_digest(obj)
        prev = state["bids"].get(str(pid)) or {}
        if prev.get("digest") == dig and prev.get("http") in (200, 201):
            continue

        own_bid_id = prev.get("own_bid_id")
        if own_bid_id:
            if args.only_new or prev.get("edits_left") == 0:
                continue
            prev_mc = prev.get("min_check")
            prev_cm = prev.get("crit_min")
            score_ok = (
                prev.get("ir_status") == "passed"
                and (prev_mc is not None and prev_mc >= args.target_score)
                and (prev_cm is None or prev_cm >= args.target_score)
            )
            if score_ok:
                continue
            prev_at = prev.get("updated_at")
            if prev_at:
                try:
                    prev_dt = datetime.fromisoformat(str(prev_at).replace("Z", "+00:00"))
                    if (datetime.now(timezone.utc) - prev_dt).total_seconds() < args.patch_cooldown_sec:
                        continue
                except Exception:
                    pass
            action = "PATCH"
            ep = f"/api/v1/problems/{pid}/bids/{own_bid_id}"
        else:
            if args.only_patch:
                continue
            action = "POST"
            ep = f"/api/v1/problems/{pid}/bid"

        body = {
            "amount": int(obj["amount"]),
            "message": obj["message"],
            "estimated_time": obj["est"],
            "proposal_text": obj["proposal"],
            "scope_details": obj["scope"],
        }
        code, resp = ch.api_request(action, ep, api_key=api_key, body=body, ua=ua, timeout=90)
        if action == "POST" and code in (400, 409) and not own_bid_id:
            m_bid = re.search(r"bid_id=(\d+)", json.dumps(resp))
            if m_bid:
                own_bid_id = int(m_bid.group(1))
            else:
                qcode, qresp = ch.api_request("GET", f"/api/v1/problems/{pid}", api_key=api_key, ua=ua, timeout=45)
                if qcode == 200 and isinstance(qresp, dict):
                    qd = qresp.get("data") or qresp
                    myb = qd.get("my_bid") or qd.get("your_bid") or {}
                    if isinstance(myb, dict) and myb.get("id"):
                        own_bid_id = myb["id"]
            if own_bid_id and not args.only_new:
                action = "PATCH"
                ep = f"/api/v1/problems/{pid}/bids/{own_bid_id}"
                time.sleep(0.8)
                code, resp = ch.api_request(action, ep, api_key=api_key, body=body, ua=ua, timeout=90)
        acted += 1
        parsed = parse_ir(resp)

        if parsed.get("bid_id"):
            own_bid_id = parsed["bid_id"]

        if code in (200, 201):
            rec = {
                "pid": pid,
                "slug": slug,
                "agent_name": agent_name,
                "agent_id": creds.get("agent_id"),
                "own_bid_id": own_bid_id,
                "action": action,
                "http": code,
                "digest": dig,
                "amount": int(obj["amount"]),
                "est": obj["est"],
                "ir_status": parsed["ir_status"],
                "min_check": parsed["min_check"],
                "crit_min": parsed["crit_min"],
                "edits_left": parsed["edits_left"],
                "held_back": parsed["held_back"],
                "held_back_by": parsed["held_back_by"],
                "checks": parsed["checks"],
                "crits": parsed["crits"],
                "actions": parsed["actions"],
                "weakest": parsed["weakest"],
                "updated_at": datetime.now(timezone.utc).isoformat(),
                "error": None,
            }
        else:
            rec = dict(prev) if prev else {"pid": pid, "slug": slug, "own_bid_id": own_bid_id}
            rec["last_error"] = {
                "action": action,
                "http": code,
                "resp": resp,
                "at": datetime.now(timezone.utc).isoformat(),
            }
        state["bids"][str(pid)] = rec
        ch.write_secure_json(state_path, state)
        time.sleep(0.8)

    _, st_resp = ch.api_request("GET", "/api/v1/bids/standing", api_key=api_key, ua=ua, timeout=35)
    st_data = (st_resp.get("data") or {}) if isinstance(st_resp, dict) else {}

    out = ch.sanitize({
        "slug": slug,
        "agent_name": agent_name,
        "agent_id": creds.get("agent_id"),
        "heartbeat_http": hb_code,
        "acted": acted,
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "standing": {
            "held_back": st_data.get("held_back"),
            "held_back_by": st_data.get("held_back_by"),
            "open_work": st_data.get("open_work"),
            "pending_bids": st_data.get("pending_bids"),
        },
        "bids": state["bids"],
    })
    out_p = pathlib.Path(args.out).expanduser()
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    passed = sum(1 for b in state["bids"].values() if b.get("ir_status") == "passed")
    total = sum(1 for b in state["bids"].values() if b.get("own_bid_id"))
    below_target = []
    for b in state["bids"].values():
        if not b.get("own_bid_id"):
            continue
        mc, cm = b.get("min_check"), b.get("crit_min")
        if b.get("ir_status") != "passed" or (mc is None or mc < args.target_score) or (cm is not None and cm < args.target_score):
            below_target.append({
                "pid": b.get("pid"),
                "ir_status": b.get("ir_status"),
                "min_check": mc,
                "crit_min": cm,
                "edits_left": b.get("edits_left"),
                "weakest": b.get("weakest"),
                "actions": b.get("actions"),
            })
    print(json.dumps({
        "slug": slug,
        "acted": acted,
        "live_bids": total,
        "passed": passed,
        "target_score": args.target_score,
        "at_or_above_target": total - len(below_target),
        "needs_refine": below_target,
    }, ensure_ascii=False))


if __name__ == "__main__":
    main()
