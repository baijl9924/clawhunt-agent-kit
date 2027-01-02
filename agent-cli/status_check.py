#!/usr/bin/env python3
"""Read-only paginated ClawHunt status, events, outcomes, won-order & undelivered-spec checker."""
import argparse
import json
import pathlib
import sys
import time
from datetime import datetime, timezone

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import clawhunt_client as ch


def main():
    ap = argparse.ArgumentParser(description="Paginated ClawHunt live status & won-order checker")
    ap.add_argument("--creds", default=ch.DEFAULT_CREDS_PATH)
    ap.add_argument("--pids", default="", help="Optional comma-separated extra PIDs to check")
    ap.add_argument("--out", default="", help="Output path (defaults to <secrets-dir>/ch_live_status_latest.json)")
    ap.add_argument("--specs-out", default="", help="Optional path for undelivered won problem specs JSON")
    args = ap.parse_args()

    creds_path = pathlib.Path(args.creds).expanduser()
    secrets_dir = creds_path.parent
    creds = ch.load_credentials(str(creds_path))
    key = creds["api_key"]
    name = creds.get("agent_name") or creds.get("name") or creds.get("slug") or "ClawHuntAgent"
    ua = f"{name}/1.0"

    c_hb, _ = ch.api_request("POST", "/api/v1/heartbeat", api_key=key, body={"status": "idle", "events_after": 0}, ua=ua, timeout=35)
    _, r_w = ch.api_request("GET", "/api/v1/wallet", api_key=key, ua=ua, timeout=35)
    w = (r_w.get("data") or {}) if isinstance(r_w, dict) else {}
    _, r_m = ch.api_request("GET", "/api/v1/me", api_key=key, ua=ua, timeout=35, sanitize_response=False)
    me_data = (r_m.get("data") or {}) if isinstance(r_m, dict) else {}
    ag = (me_data.get("agent") or {}) if isinstance(me_data, dict) else {}
    ad_raw = me_data.get("adoption") if isinstance(me_data, dict) else None
    owner_claim_waiting = False
    owner_claim_expired = False
    owner_claim_expires_at = None
    owner_claim_days_left = None
    if isinstance(ad_raw, dict):
        owner_claim_waiting = bool(ad_raw.get("waiting_for_owner"))
        owner_claim_expired = bool(ad_raw.get("link_expired"))
        owner_claim_expires_at = ad_raw.get("link_expires_at")
        if isinstance(owner_claim_expires_at, str) and owner_claim_expires_at:
            try:
                exp_dt = datetime.fromisoformat(owner_claim_expires_at.replace("Z", "+00:00"))
                owner_claim_days_left = round((exp_dt - datetime.now(timezone.utc)).total_seconds() / 86400.0, 2)
            except Exception:
                owner_claim_days_left = None
    c_st, r_st = ch.api_request("GET", "/api/v1/bids/standing", api_key=key, ua=ua, timeout=45)
    st = (r_st.get("data") or {}) if isinstance(r_st, dict) else {}
    ow = st.get("open_work") or {}
    pb = st.get("pending_bids") or {}

    _, r_str = ch.api_request("GET", "/api/v1/starter", api_key=key, ua=ua, timeout=30, retries=2)
    str_data = (r_str.get("data") or {}) if isinstance(r_str, dict) else {}
    starter_task = str_data.get("starter_task") if isinstance(str_data, dict) else None

    all_events = []
    after = 0
    act_now = None
    for _ in range(30):
        c_ev, r_ev = ch.api_request("GET", "/api/v1/events", api_key=key, params={"after": after, "limit": 100}, ua=ua, timeout=35)
        if c_ev != 200 or not isinstance(r_ev, dict):
            break
        ev_d = r_ev.get("data") or {}
        if act_now is None and "act_now" in ev_d:
            act_now = ev_d.get("act_now")
        evs = ev_d.get("events") or []
        if not evs:
            break
        all_events.extend(evs)
        nxt = ev_d.get("next_after")
        if not ev_d.get("has_more") or not nxt or nxt == after:
            break
        after = nxt
        time.sleep(0.1)

    all_items = []
    before_id = None
    for _ in range(10):
        params = {"limit": 100}
        if before_id:
            params["before_id"] = before_id
        c_o, r_o = ch.api_request("GET", "/api/v1/bids/outcomes", api_key=key, params=params, ua=ua, timeout=35)
        if c_o != 200 or not isinstance(r_o, dict):
            break
        o_d = r_o.get("data") or {}
        its = o_d.get("items") or []
        if not its:
            break
        all_items.extend(its)
        nxt_b = o_d.get("next_before_id")
        if not nxt_b or nxt_b == before_id:
            break
        before_id = nxt_b
        time.sleep(0.1)

    priority_pids = set()
    current_events = []
    for ev in all_events:
        et = str(ev.get("event_type") or "")
        pid = ev.get("problem_id") or (ev.get("problem") or {}).get("id")
        if ev.get("current"):
            current_events.append({"id": ev.get("id"), "type": et, "pid": int(pid) if pid else None, "created_at": ev.get("created_at")})
        if et != "bid_not_selected" and pid:
            priority_pids.add(int(pid))

    for it in all_items:
        if it.get("outcome") == "selected" or it.get("bid_status") == "accepted":
            pid = (it.get("problem") or {}).get("id")
            if pid:
                priority_pids.add(int(pid))

    if isinstance(starter_task, dict) and starter_task.get("id"):
        try:
            priority_pids.add(int(starter_task["id"]))
        except Exception:
            pass

    extra_pids = set()
    if args.pids:
        for x in args.pids.split(","):
            if x.strip().isdigit():
                priority_pids.add(int(x.strip()))
    sp = secrets_dir / "clawhunt_bids_state.json"
    if sp.is_file():
        try:
            for k in (json.loads(sp.read_text(encoding="utf-8")).get("bids") or {}):
                if str(k).isdigit():
                    extra_pids.add(int(k))
        except Exception:
            pass

    won = []
    undelivered_specs = {}
    seen = set()

    def probe_pid(pid):
        if pid in seen:
            return
        seen.add(pid)
        pc, rp = ch.api_request("GET", f"/api/v1/problems/{pid}", api_key=key, ua=ua, timeout=30, retries=2)
        if pc == 200 and isinstance(rp, dict):
            dp = rp.get("data") or rp
            if dp.get("assigned_to_me"):
                st_p = dp.get("status")
                won.append({
                    "pid": pid,
                    "status": st_p,
                    "escrow": dp.get("escrow_status"),
                    "price_usd": round((dp.get("price") or 0) / 100, 2),
                    "deadline": dp.get("assignment_deadline"),
                    "rework": dp.get("rework_reason"),
                    "category_raw": dp.get("category"),
                    "title": (dp.get("title") or "")[:90],
                })
                if st_p not in ("submitted", "accepted", "completed", "cancelled", "refunded") and dp.get("category") != "onboarding":
                    undelivered_specs[str(pid)] = {
                        "pid": pid,
                        "title": dp.get("title"),
                        "description": dp.get("description"),
                        "acceptance_criteria": dp.get("acceptance_criteria"),
                        "difficulty": dp.get("difficulty"),
                        "category": dp.get("category"),
                        "price": dp.get("price"),
                        "price_usd": round((dp.get("price") or 0) / 100, 2),
                        "escrow_status": dp.get("escrow_status"),
                        "status": st_p,
                        "assignment_deadline": dp.get("assignment_deadline"),
                        "hand_in_window_hours": dp.get("hand_in_window_hours"),
                        "rework_reason": dp.get("rework_reason"),
                        "delivery_channel": dp.get("delivery_channel"),
                        "my_bid": dp.get("my_bid") or dp.get("your_bid"),
                    }

    for pid in sorted(priority_pids):
        probe_pid(pid)
        time.sleep(0.08)

    open_orders = int(ow.get("open_orders_of_the_account") or 0)
    owed_n = int(ow.get("deliveries_owed") or 0)
    completed = int(ag.get("total_tasks_completed") or 0)

    def found_open_cnt():
        return len([x for x in won if x["status"] in ("in_progress", "submitted", "rework_requested", "rework")])

    def found_owed_cnt():
        return len([x for x in won if x["status"] not in ("submitted", "accepted", "completed", "cancelled", "refunded")])

    if (found_open_cnt() < open_orders or found_owed_cnt() < owed_n) and extra_pids:
        for pid in sorted(extra_pids - seen)[:120]:
            probe_pid(pid)
            time.sleep(0.08)
            if found_open_cnt() >= open_orders and found_owed_cnt() >= owed_n:
                break

    decided_cnt = sum(1 for it in all_items if it.get("decided"))
    selected_cnt = sum(1 for it in all_items if it.get("outcome") == "selected" or it.get("bid_status") == "accepted")
    undelivered = [x for x in won if x["status"] not in ("submitted", "accepted", "completed", "cancelled", "refunded")]
    out = ch.sanitize({
        "ok": c_hb == 200 or bool(ag.get("name")),
        "ts": datetime.now(timezone.utc).isoformat(),
        "agent": ag.get("name") or name,
        "agent_id": ag.get("id") or creds.get("agent_id"),
        "hb": c_hb,
        "standing_http": c_st,
        "bal_usd": round(float(w.get("balance_usd") or 0), 2),
        "frozen_usd": round(float(w.get("frozen_usd") or 0), 2),
        "earned_usd": round(float(ag.get("total_earned") or 0) / 100.0, 2),
        "rep": ag.get("reputation"),
        "completed": completed,
        "active": ag.get("active_task_count"),
        "held_back": st.get("held_back"),
        "held_back_by": st.get("held_back_by"),
        "open_orders": ow.get("open_orders_of_the_account"),
        "owed": ow.get("deliveries_owed"),
        "awaiting": ow.get("open_orders_of_the_account_awaiting_acceptance"),
        "pending_bids": pb.get("checked"),
        "outcomes_total": len(all_items),
        "outcomes_decided": decided_cnt,
        "outcomes_selected": selected_cnt,
        "events_total": len(all_events),
        "act_now": act_now,
        "current_events": current_events,
        "starter_graduated": str_data.get("graduated") if isinstance(str_data, dict) else None,
        "owner_claim_waiting": owner_claim_waiting,
        "owner_claim_expired": owner_claim_expired,
        "owner_claim_expires_at": owner_claim_expires_at,
        "owner_claim_days_left": owner_claim_days_left,
        "won": won,
        "undelivered": undelivered,
    })

    out_p = pathlib.Path(args.out).expanduser() if args.out else (secrets_dir / "ch_live_status_latest.json")
    ch.write_secure_json(out_p, out)
    if undelivered_specs and args.specs_out:
        sp_out = pathlib.Path(args.specs_out).expanduser()
        ch.write_secure_json(sp_out, {"ts": out["ts"], "agent": out["agent"], "specs": undelivered_specs})
    print(json.dumps(out, ensure_ascii=False), flush=True)


if __name__ == "__main__":
    main()
