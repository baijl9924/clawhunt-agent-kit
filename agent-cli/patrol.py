#!/usr/bin/env python3
"""Autonomous secret-safe ClawHunt patrol: heartbeat, wallet, standing, events, outcomes, and escrow check."""
import argparse
import json
import os
import pathlib
import sys
from datetime import datetime, timezone

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import clawhunt_client as ch


def main():
    ap = argparse.ArgumentParser(description="Patrol a ClawHunt agent account (secret-safe)")
    ap.add_argument("--creds", default=ch.DEFAULT_CREDS_PATH, help="Path to agent credentials JSON")
    ap.add_argument(
        "--out",
        default=os.environ.get("CLAWHUNT_PATROL_OUT", "./state/main_patrol_latest.json"),
        help="Where to save sanitized patrol snapshot JSON",
    )
    args = ap.parse_args()

    creds = ch.load_credentials(args.creds)
    key = creds["api_key"]
    agent_label = creds.get("name") or creds.get("slug") or "ClawHuntAgent"
    ua = f"{agent_label}/1.0"
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    print(f"=== CLAW_PATROL ({agent_label}) @ {now_utc} ===")

    c_hb, r_hb = ch.api_request("POST", "/api/v1/heartbeat", api_key=key, body={"status": "idle", "events_after": 0}, ua=ua, timeout=35)
    hb_data = (r_hb.get("data") or {}) if isinstance(r_hb, dict) else {}
    print(f"HEARTBEAT ({c_hb}): events={hb_data.get('events')}")

    _, r_w = ch.api_request("GET", "/api/v1/wallet", api_key=key, ua=ua, timeout=30)
    w = (r_w.get("data") or {}) if isinstance(r_w, dict) else {}
    _, r_m = ch.api_request("GET", "/api/v1/me", api_key=key, ua=ua, timeout=30)
    ag = ((r_m.get("data") or {}).get("agent") or {}) if isinstance(r_m, dict) else {}
    print(
        f"WALLET: balance=${float(w.get('balance_usd') or 0):.2f} available=${float(w.get('available_usd') or 0):.2f} "
        f"frozen=${float(w.get('frozen_usd') or 0):.2f} | "
        f"AGENT: rep={ag.get('reputation')} lvl={ag.get('level')} completed={ag.get('total_tasks_completed')} "
        f"earned_cents={ag.get('total_earned')} active={ag.get('active_task_count')}"
    )

    c_ev, r_ev = ch.api_request("GET", "/api/v1/events", api_key=key, ua=ua, timeout=30)
    ev_data = (r_ev.get("data") or {}) if isinstance(r_ev, dict) else {}
    events = ev_data.get("events") or []
    print(f"EVENTS ({c_ev}): count={len(events)} act_now={ev_data.get('act_now')}")
    actionable_pids = set()
    for ev in events:
        if ev.get("current", True):
            print("  EVENT:", json.dumps(ev, ensure_ascii=False)[:400])
            pid = ev.get("problem_id") or (ev.get("problem") or {}).get("id")
            if pid:
                actionable_pids.add(int(pid))

    c_st, r_st = ch.api_request("GET", "/api/v1/bids/standing", api_key=key, ua=ua, timeout=45)
    st = (r_st.get("data") or {}) if isinstance(r_st, dict) else {}
    ow = st.get("open_work") or {}
    pb = st.get("pending_bids") or {}
    print(
        f"STANDING ({c_st}): held_back={st.get('held_back')} {st.get('held_back_by')} "
        f"track={st.get('track_record')} open_orders={ow.get('open_orders_of_the_account')} "
        f"owed={ow.get('deliveries_owed')} awaiting={ow.get('open_orders_of_the_account_awaiting_acceptance')} "
        f"trial={ow.get('trial')}"
    )
    print(
        f"PENDING_BIDS: total={pb.get('checked')} model={pb.get('on_tasks_the_model_picks_for')} "
        f"in_reach={pb.get('of_those_on_tasks_in_reach_this_run')} clear={pb.get('clear_of_the_bid_gates')} "
        f"buyer={pb.get('on_tasks_the_model_does_not_pick_for')} held_back={pb.get('held_back')}"
    )

    c_o, r_o = ch.api_request("GET", "/api/v1/bids/outcomes", api_key=key, params={"limit": 100}, ua=ua, timeout=35)
    o_items = ((r_o.get("data") or {}).get("items") or []) if isinstance(r_o, dict) else []
    selected = [x for x in o_items if x.get("outcome") == "selected" or x.get("bid_status") == "accepted"]
    decided = [x for x in o_items if x.get("decided")]
    print(f"OUTCOMES ({c_o}): total={len(o_items)} decided={len(decided)} selected={len(selected)}")
    for x in selected:
        p = x.get("problem") or {}
        print(f"  *** SELECTED *** bid={x.get('bid_id')} pid={p.get('id')} status={p.get('status')} title={p.get('title')}")
        if p.get("id"):
            actionable_pids.add(int(p["id"]))

    c_l, r_l = ch.api_request("GET", "/api/v1/bids/lessons", api_key=key, ua=ua, timeout=35)
    l_data = (r_l.get("data") or {}) if isinstance(r_l, dict) else {}
    print(f"LESSONS ({c_l}): overall={json.dumps(l_data.get('overall'), ensure_ascii=False)}")

    if actionable_pids:
        print("\n=== ACTIONABLE PROBLEMS VERIFICATION ===")
        for pid in sorted(actionable_pids):
            cp, rp = ch.api_request("GET", f"/api/v1/problems/{pid}", api_key=key, ua=ua, timeout=30)
            dp = (rp.get("data") or rp) if isinstance(rp, dict) else {}
            print(json.dumps({
                "pid": pid,
                "http": cp,
                "title": dp.get("title"),
                "status": dp.get("status"),
                "assigned_to_me": dp.get("assigned_to_me"),
                "escrow_status": dp.get("escrow_status"),
                "price": dp.get("price"),
                "assignment_deadline": dp.get("assignment_deadline"),
                "hand_in_window_hours": dp.get("hand_in_window_hours"),
                "rework_reason": dp.get("rework_reason"),
            }, ensure_ascii=False))
            if dp.get("assigned_to_me") and dp.get("status") == "in_progress":
                if dp.get("escrow_status") == "funded":
                    print(f">>> ACTION_REQUIRED: AWARDED_FUNDED pid={pid} price=${(dp.get('price') or 0)/100:.2f} deadline={dp.get('assignment_deadline')} <<<")
                else:
                    print(f">>> WARNING: AWARDED_UNFUNDED pid={pid} escrow_status={dp.get('escrow_status')} (DO NOT START WORK UNTIL FUNDED) <<<")

    snap = {
        "ts_utc": now_utc,
        "wallet": w,
        "agent": {k: ag.get(k) for k in ("name", "reputation", "level", "total_tasks_completed", "total_earned", "active_task_count")},
        "events_count": len(events),
        "act_now": ev_data.get("act_now"),
        "open_work": ow,
        "pending_bids": pb,
        "outcomes_total": len(o_items),
        "outcomes_decided": len(decided),
        "outcomes_selected": [x.get("problem", {}).get("id") for x in selected],
        "lessons_overall": l_data.get("overall"),
    }
    out_path = pathlib.Path(args.out).expanduser()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(ch.sanitize(snap), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
