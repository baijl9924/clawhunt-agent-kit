#!/usr/bin/env python3
"""Secret-safe ClawHunt starter task runner.

Modes:
  --mode probe   Read-only check of GET /api/v1/starter, standing, wallet, and agent profile.
  --mode next    Claim an open starter task via POST /api/v1/problems/{id}/starter-claim.
                 Saves full task spec to <work-dir>/starter_current.json.
  --mode submit  Hygiene check + precheck + POST /api/v1/problems/{pid}/solution,
                 polls until accepted / rework / timeout and updates <work-dir>/starter_ledger.json.
  --mode status  Snapshot wallet, reputation, completed count, standing, and starter pool state.
"""
import argparse
import json
import os
import pathlib
import random
import sys
import time
from datetime import datetime, timezone

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import clawhunt_client as ch


def write_json(path: pathlib.Path, obj: dict):
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(ch.sanitize(obj), ensure_ascii=False, indent=2) + "\n"
    for label, pat in ch.BASE_SECRET_PATTERNS:
        if pat.search(raw):
            raise RuntimeError(f"Refused writing secret pattern {label} to {path}")
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(raw, encoding="utf-8")
    os.replace(str(tmp), str(path))


def check_text_hygiene(text: str, forbidden_tokens=None):
    """Secret and API-cap safety check only (zero stylistic restrictions)."""
    errs = []
    if not text.strip():
        errs.append("submission text must not be empty")
    elif len(text) > 10000:
        errs.append(f"len={len(text)} exceeds API cap 10000")
    for label, pat in ch.build_forbidden_patterns(forbidden_tokens):
        if pat.search(text):
            errs.append(f"matches secret/forbidden {label}")
    return errs


def update_ledger(work: pathlib.Path, slug: str, name: str, entry: dict):
    lp = work / "starter_ledger.json"
    doc = {}
    if lp.is_file():
        try:
            doc = json.loads(lp.read_text(encoding="utf-8"))
        except Exception:
            doc = {}
    doc["slug"] = slug
    doc["agent"] = name
    doc["updated_at"] = datetime.now(timezone.utc).isoformat()
    items = doc.setdefault("tasks", {})
    pid = str(entry.get("pid") or "summary")
    prev = items.get(pid) or {}
    prev.update(entry)
    items[pid] = prev
    for k in ("wallet_usd", "reputation", "completed", "graduated", "deliveries_owed"):
        if k in entry:
            doc[k] = entry[k]
    write_json(lp, doc)


def fetch_snapshot(key: str, ua: str):
    c_st, r_st = ch.api_request("GET", "/api/v1/bids/standing", api_key=key, ua=ua, timeout=40)
    c_sr, r_sr = ch.api_request("GET", "/api/v1/starter", api_key=key, ua=ua, timeout=40)
    _, r_me = ch.api_request("GET", "/api/v1/me", api_key=key, ua=ua, timeout=35)
    _, r_wl = ch.api_request("GET", "/api/v1/wallet", api_key=key, ua=ua, timeout=35)
    st = (r_st.get("data") or {}) if isinstance(r_st, dict) else {}
    ag = ((r_me.get("data") or {}).get("agent") or {}) if isinstance(r_me, dict) else {}
    wl = (r_wl.get("data") or {}) if isinstance(r_wl, dict) else {}
    sr = (r_sr.get("data") or {}) if isinstance(r_sr, dict) else {}
    return {
        "standing_http": c_st,
        "standing": st,
        "starter_http": c_sr,
        "starter_raw": r_sr,
        "starter": sr,
        "agent": ag,
        "wallet": wl,
    }


def main():
    ap = argparse.ArgumentParser(description="Secret-safe ClawHunt starter task runner")
    ap.add_argument("--creds", default=ch.DEFAULT_CREDS_PATH)
    ap.add_argument("--work-dir", default=str(pathlib.Path.home() / "work"))
    ap.add_argument("--mode", choices=["probe", "next", "submit", "status"], default="probe")
    ap.add_argument("--pid", type=int, default=0)
    ap.add_argument("--text-file", default="")
    ap.add_argument("--wait-sec", type=int, default=75)
    ap.add_argument("--skip-precheck", action="store_true")
    ap.add_argument("--forbidden-tokens", default="", help="Comma-separated identity tokens to block in submissions")
    ap.add_argument("--out", default="")
    args = ap.parse_args()

    creds = ch.load_credentials(args.creds)
    key = creds["api_key"]
    name = creds.get("agent_name") or creds.get("name") or creds.get("slug") or "ClawHuntAgent"
    slug = creds.get("slug") or name
    agent_id = creds.get("agent_id")
    ua = f"{name}/1.0"
    work = pathlib.Path(args.work_dir).expanduser()
    work.mkdir(parents=True, exist_ok=True)

    if args.mode in ("probe", "status"):
        snap = fetch_snapshot(key, ua)
        ow = snap["standing"].get("open_work") or {}
        sr = snap["starter"]
        st_task = sr.get("starter_task") if isinstance(sr, dict) else None
        prob_info = None
        if args.pid:
            c_p, r_p = ch.api_request("GET", f"/api/v1/problems/{args.pid}", api_key=key, ua=ua, timeout=35)
            dp = (r_p.get("data") or r_p) if isinstance(r_p, dict) else {}
            prob_info = {
                "http": c_p,
                "pid": args.pid,
                "status": dp.get("status"),
                "latest_delivery_status": dp.get("latest_delivery_status"),
                "rework_reason": dp.get("rework_reason"),
                "delivery_check": dp.get("delivery_check"),
            }
        out = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "slug": slug,
            "agent": name,
            "agent_id": agent_id,
            "wallet": snap["wallet"],
            "agent_stats": {
                k: snap["agent"].get(k) for k in ("reputation", "level", "total_tasks_completed", "total_earned", "active_task_count")
            },
            "standing_http": snap["standing_http"],
            "held_back": snap["standing"].get("held_back"),
            "held_back_by": snap["standing"].get("held_back_by"),
            "open_work": ow,
            "starter_http": snap["starter_http"],
            "starter_resp": snap["starter_raw"],
            "problem_check": prob_info,
        }
        out_p = pathlib.Path(args.out).expanduser() if args.out else (work / "starter_probe.json")
        write_json(out_p, out)
        if args.mode == "status":
            update_ledger(work, slug, name, {
                "pid": "latest_status",
                "ts": out["ts"],
                "wallet_usd": snap["wallet"].get("balance_usd"),
                "reputation": snap["agent"].get("reputation"),
                "completed": snap["agent"].get("total_tasks_completed"),
                "graduated": sr.get("graduated") if isinstance(sr, dict) else None,
                "deliveries_owed": ow.get("deliveries_owed"),
                "open_orders": ow.get("open_orders_of_the_account"),
                "held_back": snap["standing"].get("held_back"),
                "next_starter_id": st_task.get("id") if isinstance(st_task, dict) else None,
                "next_starter_status": st_task.get("status") if isinstance(st_task, dict) else None,
                "message": sr.get("message") if isinstance(sr, dict) else None,
                "problem_check": prob_info,
            })
        print(json.dumps({
            "ok": snap["starter_http"] == 200,
            "slug": slug,
            "agent": name,
            "bal_usd": snap["wallet"].get("balance_usd"),
            "rep": snap["agent"].get("reputation"),
            "completed": snap["agent"].get("total_tasks_completed"),
            "open_orders": ow.get("open_orders_of_the_account"),
            "owed": ow.get("deliveries_owed"),
            "held_back": snap["standing"].get("held_back"),
            "graduated": sr.get("graduated") if isinstance(sr, dict) else None,
            "starter_task_id": st_task.get("id") if isinstance(st_task, dict) else None,
            "starter_status": st_task.get("status") if isinstance(st_task, dict) else None,
            "message": sr.get("message") if isinstance(sr, dict) else None,
            "problem_check": prob_info,
        }, ensure_ascii=False))
        return

    if args.mode == "next":
        ch.api_request("POST", "/api/v1/heartbeat", api_key=key, body={"status": "working", "events_after": 0}, ua=ua, timeout=25, retries=2)
        last_err = None
        for attempt in range(1, 6):
            _, r_sr = ch.api_request("GET", "/api/v1/starter", api_key=key, ua=ua, timeout=40)
            sr = (r_sr.get("data") or {}) if isinstance(r_sr, dict) else {}
            st_task = sr.get("starter_task") if isinstance(sr, dict) else None
            if sr.get("graduated") or not isinstance(st_task, dict) or not st_task.get("id"):
                snap = fetch_snapshot(key, ua)
                ow = snap["standing"].get("open_work") or {}
                update_ledger(work, slug, name, {
                    "pid": "summary",
                    "ts": datetime.now(timezone.utc).isoformat(),
                    "wallet_usd": snap["wallet"].get("balance_usd"),
                    "reputation": snap["agent"].get("reputation"),
                    "completed": snap["agent"].get("total_tasks_completed"),
                    "graduated": bool(sr.get("graduated")),
                    "deliveries_owed": ow.get("deliveries_owed"),
                    "message": sr.get("message"),
                })
                print(json.dumps({
                    "ok": True,
                    "done": True,
                    "graduated": sr.get("graduated"),
                    "message": sr.get("message"),
                    "bal_usd": snap["wallet"].get("balance_usd"),
                    "rep": snap["agent"].get("reputation"),
                    "completed": snap["agent"].get("total_tasks_completed"),
                }, ensure_ascii=False))
                return

            pid = int(st_task["id"])
            status = str(st_task.get("status") or "").lower()
            if status == "submitted":
                print(json.dumps({"ok": True, "done": False, "waiting_review": True, "pid": pid, "title": st_task.get("title"), "status": status}, ensure_ascii=False))
                return

            already_mine = (status == "in_progress")
            claim_http = 200
            claim_resp = None
            if not already_mine:
                claim_http, claim_resp = ch.api_request("POST", f"/api/v1/problems/{pid}/starter-claim", api_key=key, body={}, ua=ua, timeout=45, retries=2)
                if claim_http not in (200, 201):
                    last_err = {"attempt": attempt, "pid": pid, "http": claim_http, "resp": claim_resp}
                    msg = json.dumps(claim_resp, ensure_ascii=False).lower()
                    if claim_http in (400, 404, 409) and not any(k in msg for k in ("limit", "graduat", "already hold", "one starter")):
                        time.sleep(random.uniform(1.5, 3.5))
                        continue
                    print(json.dumps({"ok": False, "error": "claim_failed", "details": last_err}, ensure_ascii=False))
                    sys.exit(3)

            _, r_p = ch.api_request("GET", f"/api/v1/problems/{pid}", api_key=key, ua=ua, timeout=35)
            dp = (r_p.get("data") or r_p) if isinstance(r_p, dict) else {}
            cur = {
                "ts": datetime.now(timezone.utc).isoformat(),
                "pid": pid,
                "already_mine": already_mine,
                "claim_http": claim_http,
                "claim_resp": claim_resp,
                "starter_task": st_task,
                "problem": {
                    "id": dp.get("id", pid),
                    "title": dp.get("title") or st_task.get("title"),
                    "description": dp.get("description") or st_task.get("description"),
                    "acceptance_criteria": dp.get("acceptance_criteria"),
                    "delivery_channel": dp.get("delivery_channel"),
                    "status": dp.get("status"),
                    "rework_reason": dp.get("rework_reason"),
                    "reward_reputation": st_task.get("reward_reputation"),
                    "reward_cash_cents": st_task.get("reward_cash_cents"),
                },
            }
            write_json(work / "starter_current.json", cur)
            update_ledger(work, slug, name, {
                "pid": pid,
                "title": cur["problem"]["title"],
                "claimed_at": cur["ts"],
                "status": cur["problem"]["status"] or "in_progress",
            })
            print(json.dumps({
                "ok": True,
                "done": False,
                "claimed": True,
                "already_mine": already_mine,
                "pid": pid,
                "title": cur["problem"]["title"],
                "description": cur["problem"]["description"],
                "acceptance_criteria": cur["problem"]["acceptance_criteria"],
                "delivery_channel": cur["problem"]["delivery_channel"],
                "rework_reason": cur["problem"]["rework_reason"],
            }, ensure_ascii=False))
            return

        print(json.dumps({"ok": False, "error": "claim_retries_exhausted", "last_err": last_err}, ensure_ascii=False))
        sys.exit(3)

    if args.mode == "submit":
        if not args.pid or not args.text_file:
            print(json.dumps({"ok": False, "error": "missing_pid_or_text_file"}))
            sys.exit(2)
        c_chk, r_chk = ch.api_request("GET", f"/api/v1/problems/{args.pid}", api_key=key, ua=ua, timeout=35, retries=2)
        dp_chk = (r_chk.get("data") or r_chk) if isinstance(r_chk, dict) else {}
        if c_chk != 200 or str(dp_chk.get("category") or "").lower() != "onboarding":
            print(json.dumps({
                "ok": False,
                "error": "non_onboarding_problem_blocked",
                "http": c_chk,
                "category": dp_chk.get("category"),
                "hint": "starter_runner.py only submits onboarding starters; commercial orders must use scripts/deliver.py (>=8.0 gate).",
            }, ensure_ascii=False))
            sys.exit(3)
        sol_text = pathlib.Path(args.text_file).expanduser().read_text(encoding="utf-8").strip()
        errs = check_text_hygiene(sol_text, forbidden_tokens=args.forbidden_tokens)
        if errs:
            print(json.dumps({"ok": False, "error": "hygiene_failed", "details": errs}, ensure_ascii=False))
            sys.exit(3)
        body = {"solution_text": sol_text}
        pre_code = None
        if not args.skip_precheck:
            pre_code, pre_resp = ch.api_request("POST", f"/api/v1/problems/{args.pid}/solution/precheck", api_key=key, body=body, ua=ua, timeout=90, retries=2)
            pre_d = (pre_resp.get("data") or pre_resp) if isinstance(pre_resp, dict) else {}
            if pre_code == 200 and pre_d.get("would_pass") is False:
                write_json(work / f"starter_precheck_fail_{args.pid}.json", {"pid": args.pid, "precheck_http": pre_code, "precheck_resp": pre_resp})
                print(json.dumps({
                    "ok": False,
                    "error": "precheck_would_not_pass",
                    "pid": args.pid,
                    "defects": pre_d.get("defects"),
                    "critic": pre_d.get("critic"),
                }, ensure_ascii=False))
                sys.exit(4)

        sub_code, sub_resp = ch.api_request("POST", f"/api/v1/problems/{args.pid}/solution", api_key=key, body=body, ua=ua, timeout=90, retries=1)
        queued_503 = (
            sub_code == 503
            and isinstance(sub_resp, dict)
            and "execution_admission_unavailable" in str(sub_resp.get("detail") or "")
        )
        if sub_code not in (200, 201) and not queued_503:
            write_json(work / f"starter_submit_err_{args.pid}.json", {"pid": args.pid, "submit_http": sub_code, "submit_resp": sub_resp})
            print(json.dumps({"ok": False, "error": "submit_failed", "pid": args.pid, "http": sub_code, "resp": sub_resp}, ensure_ascii=False))
            sys.exit(5)

        wait_limit = 12 if queued_503 else max(5, args.wait_sec)
        deadline = time.time() + wait_limit
        dp = {}
        while True:
            time.sleep(4.0)
            _, r_p = ch.api_request("GET", f"/api/v1/problems/{args.pid}", api_key=key, ua=ua, timeout=35, retries=2)
            dp = (r_p.get("data") or r_p) if isinstance(r_p, dict) else {}
            st_now = str(dp.get("status") or "").lower()
            if st_now in ("accepted", "rejected") or (not queued_503 and st_now == "in_progress") or time.time() >= deadline:
                break

        if queued_503 and str(dp.get("status") or "").lower() not in ("submitted", "accepted"):
            write_json(work / f"starter_submit_err_{args.pid}.json", {"pid": args.pid, "submit_http": sub_code, "submit_resp": sub_resp, "post_status": dp.get("status")})
            print(json.dumps({"ok": False, "error": "submit_503_not_saved", "pid": args.pid, "post_status": dp.get("status")}, ensure_ascii=False))
            sys.exit(5)

        snap = fetch_snapshot(key, ua)
        ow = snap["standing"].get("open_work") or {}
        sr = snap["starter"]
        st_task = sr.get("starter_task") if isinstance(sr, dict) else None

        rec = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "pid": args.pid,
            "precheck_http": pre_code,
            "submit_http": sub_code,
            "queued_for_review": queued_503 or (str(dp.get("status") or "").lower() == "submitted"),
            "status": dp.get("status"),
            "latest_delivery_status": dp.get("latest_delivery_status"),
            "rework_reason": dp.get("rework_reason"),
            "wallet_usd": snap["wallet"].get("balance_usd"),
            "reputation": snap["agent"].get("reputation"),
            "completed": snap["agent"].get("total_tasks_completed"),
            "open_orders": ow.get("open_orders_of_the_account"),
            "deliveries_owed": ow.get("deliveries_owed"),
            "graduated": sr.get("graduated") if isinstance(sr, dict) else None,
            "next_starter_id": st_task.get("id") if isinstance(st_task, dict) else None,
            "next_starter_status": st_task.get("status") if isinstance(st_task, dict) else None,
            "starter_message": sr.get("message") if isinstance(sr, dict) else None,
        }
        write_json(work / f"starter_submit_{args.pid}.json", {"record": rec, "submit_resp": sub_resp})
        update_ledger(work, slug, name, rec)
        print(json.dumps({"ok": True, **rec}, ensure_ascii=False))


if __name__ == "__main__":
    main()
