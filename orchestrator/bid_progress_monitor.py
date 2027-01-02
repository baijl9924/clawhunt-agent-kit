#!/usr/bin/env python3
"""Zero-chat Muse bidding & refinement progress tracker across all fleet cloud sandboxes."""
import argparse
import json
import os
import pathlib
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
import common
import worker_transport as wt

CST = timezone(timedelta(hours=8))


def _read_remote_json(aid: str, rel: str):
    r = wt.fs_read_bytes(aid, rel, timeout=15)
    if not r.get("ok"):
        return None
    try:
        return json.loads(r["raw_bytes"].decode("utf-8", "replace"))
    except Exception:
        return None


def _summarize_bid_result(doc: dict | None):
    if not isinstance(doc, dict):
        return None
    if "live_bids" in doc:
        return {
            "live": int(doc.get("live_bids") or 0),
            "ge90": int(doc.get("at_or_above_090") or 0),
            "needs_refine": int(doc.get("needs_refine_count") or 0),
            "errors": len(doc.get("errors") or []),
            "updated_at": doc.get("updated_at"),
        }
    bids = doc.get("bids")
    if isinstance(bids, dict):
        vals = [v for v in bids.values() if isinstance(v, dict)]
        live = sum(1 for v in vals if v.get("http") in (200, 201) or v.get("own_bid_id"))
        ge90 = sum(1 for v in vals if isinstance(v.get("min_check"), (int, float)) and float(v["min_check"]) >= 0.90)
        editable = sum(
            1 for v in vals
            if (not isinstance(v.get("min_check"), (int, float)) or float(v["min_check"]) < 0.90)
            and int(v.get("edits_left") or 0) > 0
        )
        errs = sum(1 for v in vals if v.get("error"))
        return {
            "live": live,
            "ge90": ge90,
            "needs_refine": editable,
            "acted": int(doc.get("acted") or 0),
            "errors": errs,
            "updated_at": doc.get("updated_at"),
        }
    return None


def filter_fleet_escalations(escalations: list, agents: list) -> list:
    """Keep only escalations belonging to accounts declared in the current fleet."""
    if not escalations or not agents:
        return list(escalations or [])
    aids = {str(a.get("accountId") or "").strip() for a in agents if isinstance(a, dict) and a.get("accountId")}
    slugs = {str(a.get("slug") or "").strip() for a in agents if isinstance(a, dict) and a.get("slug")}
    bots = {str(a.get("botId") or "").strip() for a in agents if isinstance(a, dict) and a.get("botId")}
    if not (aids or slugs or bots):
        return list(escalations)
    out = []
    for e in escalations:
        if not isinstance(e, dict):
            continue
        eid = str(e.get("accountId") or e.get("id") or "").strip()
        eslug = str(e.get("slug") or "").strip()
        ebot = str(e.get("botId") or "").strip()
        if (eid and eid in aids) or (eslug and eslug in slugs) or (ebot and ebot in bots):
            out.append(e)
    return out


def main():
    ap = argparse.ArgumentParser(description="Track Muse bidding & refinement completion across fleet sandboxes")
    ap.add_argument("--round", dest="round_no", type=int, default=4)
    args = ap.parse_args()

    doc = common.load_fleet_doc()
    agents = [a for a in (doc.get("agents") or []) if isinstance(a, dict)]

    # Fetch live BotArk worker statuses once
    live_map = {}
    ml = wt.list_muses(timeout=20)
    if ml.get("ok"):
        for m in ml.get("muses") or ml.get("workers") or []:
            aid = m.get("accountId") or m.get("id")
            if aid:
                live_map[aid] = m.get("status") or ("offline" if m.get("dormant") else "online")

    esc_res = wt.get_escalations()
    escalations = filter_fleet_escalations(esc_res.get("escalations") or [], agents)

    def _probe(a):
        slug = a["slug"]
        aid = a["accountId"]
        r_target = _read_remote_json(aid, f"work/bid_targets_r{args.round_no}.json")
        r_res = _read_remote_json(aid, f"work/bid_results_r{args.round_no}.json")
        r_state = _read_remote_json(aid, ".secrets/clawhunt_bids_state.json")
        r_ref_t = _read_remote_json(aid, "work/r3_refine_targets.json")
        r_ref_res = _read_remote_json(aid, "work/r3_refine_results.json")

        r_target_cnt = len((r_target or {}).get("tasks") or []) if isinstance(r_target, dict) else 0
        ref_target_cnt = len((r_ref_t or {}).get("pids") or []) if isinstance(r_ref_t, dict) else 0

        r_sum = _summarize_bid_result(r_res)
        ref_sum = _summarize_bid_result(r_ref_res)
        st_sum = _summarize_bid_result(r_state)

        return {
            "slug": slug,
            "name": a.get("name"),
            "accountId": aid,
            "muse_status": live_map.get(aid, "unknown"),
            "r_round": args.round_no,
            "r_target_count": r_target_cnt,
            "r_result": r_sum,
            "ref_target_count": ref_target_cnt,
            "ref_result": ref_sum,
            "state_summary": st_sum,
        }

    with ThreadPoolExecutor(max_workers=6) as ex:
        rows = list(ex.map(_probe, agents))

    now_utc = datetime.now(timezone.utc)
    now_cst = now_utc.astimezone(CST)

    tot_r_targets = sum(r["r_target_count"] for r in rows)
    tot_r_live = sum((r["r_result"] or {}).get("live", 0) for r in rows)
    tot_r_ge90 = sum((r["r_result"] or {}).get("ge90", 0) for r in rows)
    tot_ref_targets = sum(r["ref_target_count"] for r in rows)
    tot_ref_ge90 = sum((r["ref_result"] or {}).get("ge90", 0) for r in rows)
    busy_cnt = sum(1 for r in rows if r["muse_status"] == "busy")
    online_cnt = sum(1 for r in rows if r["muse_status"] == "online")

    payload = {
        "generated_at_utc": now_utc.isoformat(),
        "round": args.round_no,
        "summary": {
            "total_agents": len(rows),
            "online": online_cnt,
            "busy": busy_cnt,
            "r_targets": tot_r_targets,
            "r_submitted": tot_r_live,
            "r_ge90": tot_r_ge90,
            "r3_refine_targets": tot_ref_targets,
            "r3_refine_ge90": tot_ref_ge90,
            "escalations_count": len(escalations),
        },
        "escalations": escalations[:20],
        "agents": rows,
    }

    out_json = common.STATE_DIR / "bid_progress_latest.json"
    out_json.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.chmod(out_json, 0o600)

    md = [
        f"# Muse Bidding & Refinement Progress (Round {args.round_no})",
        "",
        f"> Generated: **{now_cst.strftime('%Y-%m-%d %H:%M:%S CST')}** (`{now_utc.strftime('%Y-%m-%d %H:%M:%S UTC')}`)  ",
        f"> Muses: **{online_cnt} online / {busy_cnt} busy** | R{args.round_no} Submitted: **{tot_r_live}/{tot_r_targets}** (`>=0.90`: **{tot_r_ge90}**) | R3 Refine Targets: **{tot_ref_targets}** (`>=0.90`: **{tot_ref_ge90}**) | Escalations: **{len(escalations)}**",
        "",
        f"| Slug | Agent | Muse State | R3 Refine (Target / >=0.90) | R{args.round_no} Targets | R{args.round_no} Done (Live / >=0.90 / Refine) | Sandbox State (Live / >=0.90) |",
        "| :--- | :--- | :---: | :---: | ---: | :---: | :---: |",
    ]
    for r in rows:
        rr = r["r_result"]
        rf = r["ref_result"]
        ss = r["state_summary"]
        r3_s = f"{r['ref_target_count']} / {rf['ge90']}" if (r["ref_target_count"] and rf) else (f"{r['ref_target_count']} / working" if r["ref_target_count"] else "-")
        r4_s = f"{rr['live']} / {rr['ge90']} / {rr['needs_refine']}" if rr else ("working" if r["r_target_count"] else "-")
        ss_s = f"{ss['live']} / {ss['ge90']}" if ss else "-"
        md.append(f"| `{r['slug']}` | {r['name']} | {r['muse_status']} | {r3_s} | {r['r_target_count']} | {r4_s} | {ss_s} |")
    md.append("")
    if escalations:
        md.append("## Active Escalations")
        for e in escalations[:15]:
            md.append(f"- `{json.dumps(e, ensure_ascii=False)[:220]}`")
        md.append("")

    out_md = common.STATE_DIR / "BID_PROGRESS_LATEST.md"
    out_md.write_text("\n".join(md), encoding="utf-8")

    print(json.dumps({"ok": True, "ts_utc": now_utc.isoformat(), **payload["summary"], "report": str(out_md)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
