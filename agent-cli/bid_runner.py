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

IR_UNAVAILABLE_CIRCUIT_THRESHOLD = 2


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


def _preserve_on_reject(prev: dict, pid: int, err: str) -> dict:
    """Record a local draft validation error without wiping prior live bid metadata."""
    rec = dict(prev) if isinstance(prev, dict) else {}
    rec["pid"] = pid
    rec["error"] = err
    return rec


def main(argv=None):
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
    args = ap.parse_args(argv)
    args.target_score = max(0.90, float(args.target_score))
    args.patch_cooldown_sec = max(120, int(args.patch_cooldown_sec))

    creds = ch.load_credentials(args.creds)
    api_key = creds["api_key"]
    slug = creds.get("slug", "unknown")
    agent_name = creds.get("name", slug)
    ua = f"{agent_name}/1.0"

    state_path = pathlib.Path(args.state).expanduser()
    state = json.loads(state_path.read_text(encoding="utf-8")) if state_path.is_file() else {"bids": {}}
    state.setdefault("bids", {})

    bundle = json.loads(pathlib.Path(args.bundle).read_text(encoding="utf-8"))
    drafts = bundle.get("drafts") if isinstance(bundle, dict) else bundle
    pid_filter = {int(x) for x in args.pids.split(",") if x.strip()} if args.pids else None
    forbidden_patterns = ch.build_forbidden_patterns(args.forbidden_tokens)

    bundle_pids: list[int] = []
    seen_bundle_pids: set[int] = set()
    for obj in drafts:
        p = int(obj["pid"])
        if pid_filter and p not in pid_filter:
            continue
        if p not in seen_bundle_pids:
            seen_bundle_pids.add(p)
            bundle_pids.append(p)

    hb_code, _ = ch.api_request("POST", "/api/v1/heartbeat", api_key=api_key, body={"status": "idle", "events_after": 0}, ua=ua, timeout=25)

    acted = 0
    consec_ir_unavail = 0
    circuit_broken = False
    circuit_reason = None

    for obj in drafts:
        pid = int(obj["pid"])
        if pid_filter and pid not in pid_filter:
            continue

        prev = state["bids"].get(str(pid)) or {}

        raw_check = json.dumps(obj, ensure_ascii=False)
        hit = next((lbl for lbl, pat in forbidden_patterns if pat.search(raw_check)), None)
        if hit:
            state["bids"][str(pid)] = _preserve_on_reject(prev, pid, f"REFUSED_FORBIDDEN_PATTERN:{hit}")
            ch.write_secure_json(state_path, state)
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
            state["bids"][str(pid)] = _preserve_on_reject(prev, pid, "REFUSED_INCOMPLETE_DRAFT_FIELDS")
            ch.write_secure_json(state_path, state)
            continue

        dig = payload_digest(obj)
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

        now_iso = datetime.now(timezone.utc).isoformat()
        if code in (200, 201):
            is_unavail = (parsed["ir_status"] == "unavailable")
            # Preserve prior non-null IR scores when a PATCH hits temporary platform IR outage
            preserve_scores = is_unavail and action == "PATCH" and bool(prev)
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
                "min_check": parsed["min_check"] if (parsed["min_check"] is not None or not preserve_scores) else prev.get("min_check"),
                "crit_min": parsed["crit_min"] if (parsed["crit_min"] is not None or not preserve_scores) else prev.get("crit_min"),
                "edits_left": parsed["edits_left"] if (parsed["edits_left"] is not None or not preserve_scores) else prev.get("edits_left"),
                "held_back": parsed["held_back"] if parsed["held_back"] is not None else (prev.get("held_back") if preserve_scores else None),
                "held_back_by": parsed["held_back_by"] if parsed["held_back_by"] is not None else (prev.get("held_back_by") if preserve_scores else None),
                "checks": parsed["checks"] if (parsed["checks"] or not preserve_scores) else (prev.get("checks") or {}),
                "crits": parsed["crits"] if (parsed["crits"] or not preserve_scores) else (prev.get("crits") or {}),
                "actions": parsed["actions"] if (parsed["actions"] or not preserve_scores) else (prev.get("actions") or {}),
                "weakest": parsed["weakest"] if (parsed["weakest"] or not preserve_scores) else (prev.get("weakest") or {}),
                "updated_at": now_iso,
                "error": None,
            }
            if preserve_scores and prev.get("ir_status"):
                rec["prev_ir_status"] = prev.get("ir_status")
            if is_unavail:
                rec["ir_unavailable_at"] = now_iso
                consec_ir_unavail += 1
            else:
                consec_ir_unavail = 0
        else:
            rec = dict(prev) if prev else {"pid": pid, "slug": slug, "own_bid_id": own_bid_id}
            rec["last_error"] = {
                "action": action,
                "http": code,
                "resp": resp,
                "at": now_iso,
            }
        state["bids"][str(pid)] = rec
        ch.write_secure_json(state_path, state)

        if consec_ir_unavail >= IR_UNAVAILABLE_CIRCUIT_THRESHOLD:
            circuit_broken = True
            circuit_reason = f"consecutive_ir_unavailable:{consec_ir_unavail}"
            break
        time.sleep(0.8)

    _, st_resp = ch.api_request("GET", "/api/v1/bids/standing", api_key=api_key, ua=ua, timeout=35)
    st_data = (st_resp.get("data") or {}) if isinstance(st_resp, dict) else {}

    scoped_bids = {str(p): state["bids"][str(p)] for p in bundle_pids if str(p) in state["bids"]}

    out = ch.sanitize({
        "slug": slug,
        "agent_name": agent_name,
        "agent_id": creds.get("agent_id"),
        "heartbeat_http": hb_code,
        "acted": acted,
        "bundle_pids": bundle_pids,
        "circuit_breaker": {
            "triggered": circuit_broken,
            "reason": circuit_reason,
            "consecutive_ir_unavailable": consec_ir_unavail,
        },
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "standing": {
            "held_back": st_data.get("held_back"),
            "held_back_by": st_data.get("held_back_by"),
            "open_work": st_data.get("open_work"),
            "pending_bids": st_data.get("pending_bids"),
        },
        "bids": scoped_bids,
    })
    out_p = pathlib.Path(args.out).expanduser()
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    passed = sum(1 for b in scoped_bids.values() if b.get("ir_status") == "passed")
    unavailable = sum(1 for b in scoped_bids.values() if b.get("ir_status") == "unavailable")
    total = sum(1 for b in scoped_bids.values() if b.get("own_bid_id"))
    at_or_above = 0
    below_target = []
    for b in scoped_bids.values():
        if not b.get("own_bid_id"):
            continue
        mc, cm = b.get("min_check"), b.get("crit_min")
        if (
            b.get("ir_status") == "passed"
            and isinstance(mc, (int, float)) and mc >= args.target_score
            and (cm is None or (isinstance(cm, (int, float)) and cm >= args.target_score))
        ):
            at_or_above += 1
        elif b.get("ir_status") != "unavailable":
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
        "bundle_pids": bundle_pids,
        "live_bids": total,
        "passed": passed,
        "unavailable": unavailable,
        "target_score": args.target_score,
        "at_or_above_target": at_or_above,
        "circuit_breaker_triggered": circuit_broken,
        "needs_refine": below_target,
    }, ensure_ascii=False))


if __name__ == "__main__":
    main()
