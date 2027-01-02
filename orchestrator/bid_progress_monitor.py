#!/usr/bin/env python3
"""Zero-chat Muse bidding & refinement progress tracker across all fleet cloud sandboxes."""
import argparse
import json
import os
import pathlib
import re
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
import common
import worker_transport as wt

CST = timezone(timedelta(hours=8))
ROUND_FILE_RE = re.compile(r"^bid_(?:targets|results)_r(\d+)\.json$")


def _read_remote_json(aid: str, rel: str):
    r = wt.fs_read_bytes(aid, rel, timeout=15)
    if not r.get("ok"):
        return None
    try:
        return json.loads(r["raw_bytes"].decode("utf-8", "replace"))
    except Exception:
        return None


def _extract_target_pids(target_doc: dict | None) -> list[int]:
    if not isinstance(target_doc, dict):
        return []
    pids: list[int] = []
    for item in target_doc.get("tasks") or []:
        if isinstance(item, dict):
            raw_p = item.get("pid") or item.get("problem_id")
            if raw_p is not None and str(raw_p).isdigit():
                pids.append(int(raw_p))
        elif isinstance(item, int) or (isinstance(item, str) and item.isdigit()):
            pids.append(int(item))
    for raw_p in target_doc.get("pids") or []:
        if isinstance(raw_p, int) or (isinstance(raw_p, str) and raw_p.isdigit()):
            p_int = int(raw_p)
            if p_int not in pids:
                pids.append(p_int)
    return pids


def detect_latest_round(agents: list[dict], fallback: int = 4) -> int:
    """Auto-detect highest `bid_targets_r*.json` (or `bid_results_r*.json`) round across sandboxes."""
    if not agents:
        return fallback

    def _scan_work(a: dict) -> int:
        aid = a.get("accountId")
        if not aid:
            return 0
        try:
            res = wt.fs_list(aid, "work", timeout=15)
        except Exception:
            return 0
        if not isinstance(res, dict) or not res.get("ok"):
            return 0
        best = 0
        entries = res.get("entries") or res.get("files") or res.get("items") or []
        for entry in entries:
            name = entry.get("name") if isinstance(entry, dict) else str(entry)
            name = pathlib.PurePosixPath(name).name
            m = ROUND_FILE_RE.match(name)
            if m:
                best = max(best, int(m.group(1)))
        return best

    with ThreadPoolExecutor(max_workers=6) as ex:
        found = list(ex.map(_scan_work, agents))
    highest = max(found, default=0)
    return highest if highest > 0 else fallback


def _summarize_bid_result(doc: dict | None, target_pids=None):
    if not isinstance(doc, dict):
        return None
    if "live_bids" in doc and "bids" not in doc:
        return {
            "live": int(doc.get("live_bids") or 0),
            "ge90": int(doc.get("at_or_above_090") or doc.get("at_or_above_target") or 0),
            "unavailable": int(doc.get("unavailable") or 0),
            "needs_refine": int(doc.get("needs_refine_count") or 0),
            "errors": len(doc.get("errors") or []),
            "updated_at": doc.get("updated_at"),
        }
    bids = doc.get("bids")
    if isinstance(bids, dict):
        pid_scope: set[int] | None = None
        if target_pids:
            pid_scope = {int(p) for p in target_pids if str(p).isdigit()}
        elif isinstance(doc.get("bundle_pids"), list) and doc["bundle_pids"]:
            pid_scope = {int(p) for p in doc["bundle_pids"] if str(p).isdigit()}

        vals = []
        for k, v in bids.items():
            if not isinstance(v, dict):
                continue
            if pid_scope is not None:
                v_pid = v.get("pid")
                key_int = int(k) if str(k).isdigit() else None
                pid_int = int(v_pid) if (v_pid is not None and str(v_pid).isdigit()) else key_int
                if pid_int is None or pid_int not in pid_scope:
                    continue
            vals.append(v)

        live = 0
        ge90 = 0
        unavailable = 0
        editable = 0
        errs = 0
        for v in vals:
            is_live = bool(v.get("http") in (200, 201) or v.get("own_bid_id"))
            if is_live:
                live += 1
            if v.get("error") or v.get("last_error"):
                errs += 1

            ir_status = v.get("ir_status")
            if ir_status == "unavailable":
                unavailable += 1
                continue

            mc = v.get("min_check")
            cm = v.get("crit_min")
            is_ge90 = (
                ir_status == "passed"
                and isinstance(mc, (int, float))
                and float(mc) >= 0.90
                and (cm is None or (isinstance(cm, (int, float)) and float(cm) >= 0.90))
            )
            if is_ge90:
                ge90 += 1
            elif is_live:
                edits_left = v.get("edits_left")
                is_post_unknown_edits = (edits_left is None and str(v.get("action") or "").upper() == "POST")
                if is_post_unknown_edits or (isinstance(edits_left, (int, float)) and int(edits_left) > 0):
                    editable += 1

        return {
            "live": live,
            "ge90": ge90,
            "unavailable": unavailable,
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


def _write_atomic(path: pathlib.Path, content: str, mode: int | None = None):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".{path.name}.{os.getpid()}.tmp"
    if mode is not None:
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
    else:
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
    os.replace(str(tmp), str(path))
    if mode is not None:
        os.chmod(path, mode)


def main():
    ap = argparse.ArgumentParser(description="Track Muse bidding & refinement completion across fleet sandboxes")
    ap.add_argument("--round", dest="round_no", type=int, default=0, help="Round number (0 = auto-detect highest bid_targets_r*.json round)")
    args = ap.parse_args()

    doc = common.load_fleet_doc()
    agents = [a for a in (doc.get("agents") or []) if isinstance(a, dict)]

    round_no = args.round_no if args.round_no > 0 else detect_latest_round(agents, fallback=4)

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
        r_target = _read_remote_json(aid, f"work/bid_targets_r{round_no}.json")
        r_res = _read_remote_json(aid, f"work/bid_results_r{round_no}.json")
        r_state = _read_remote_json(aid, ".secrets/clawhunt_bids_state.json")
        r_ref_t = _read_remote_json(aid, "work/r3_refine_targets.json")
        r_ref_res = _read_remote_json(aid, "work/r3_refine_results.json")

        r_target_pids = _extract_target_pids(r_target)
        ref_target_pids = _extract_target_pids(r_ref_t)
        r_target_cnt = len(r_target_pids) if r_target_pids else (len((r_target or {}).get("tasks") or []) if isinstance(r_target, dict) else 0)
        ref_target_cnt = len(ref_target_pids) if ref_target_pids else (len((r_ref_t or {}).get("pids") or []) if isinstance(r_ref_t, dict) else 0)

        r_sum = _summarize_bid_result(r_res, target_pids=r_target_pids or None)
        ref_sum = _summarize_bid_result(r_ref_res, target_pids=ref_target_pids or None)
        st_sum = _summarize_bid_result(r_state)

        return {
            "slug": slug,
            "name": a.get("name"),
            "accountId": aid,
            "muse_status": live_map.get(aid, "unknown"),
            "r_round": round_no,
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
    tot_r_unavail = sum((r["r_result"] or {}).get("unavailable", 0) for r in rows)
    tot_r_refine = sum((r["r_result"] or {}).get("needs_refine", 0) for r in rows)
    tot_r_errors = sum((r["r_result"] or {}).get("errors", 0) for r in rows)
    tot_ref_targets = sum(r["ref_target_count"] for r in rows)
    tot_ref_ge90 = sum((r["ref_result"] or {}).get("ge90", 0) for r in rows)
    tot_ref_unavail = sum((r["ref_result"] or {}).get("unavailable", 0) for r in rows)
    busy_cnt = sum(1 for r in rows if r["muse_status"] == "busy")
    online_cnt = sum(1 for r in rows if r["muse_status"] == "online")

    payload = {
        "generated_at_utc": now_utc.isoformat(),
        "round": round_no,
        "summary": {
            "total_agents": len(rows),
            "online": online_cnt,
            "busy": busy_cnt,
            "r_targets": tot_r_targets,
            "r_submitted": tot_r_live,
            "r_ge90": tot_r_ge90,
            "r_unavailable": tot_r_unavail,
            "r_needs_refine": tot_r_refine,
            "r_errors": tot_r_errors,
            "r3_refine_targets": tot_ref_targets,
            "r3_refine_ge90": tot_ref_ge90,
            "r3_refine_unavailable": tot_ref_unavail,
            "escalations_count": len(escalations),
        },
        "escalations": escalations[:20],
        "agents": rows,
    }

    out_json = common.STATE_DIR / "bid_progress_latest.json"
    _write_atomic(out_json, json.dumps(payload, ensure_ascii=False, indent=2) + "\n", mode=0o600)

    md = [
        f"# Muse Bidding & Refinement Progress (Round {round_no})",
        "",
        f"> Generated: **{now_cst.strftime('%Y-%m-%d %H:%M:%S CST')}** (`{now_utc.strftime('%Y-%m-%d %H:%M:%S UTC')}`)  ",
        f"> Muses: **{online_cnt} online / {busy_cnt} busy** | R{round_no} Submitted: **{tot_r_live}/{tot_r_targets}** (`>=0.90`: **{tot_r_ge90}**, `IR unavail`: **{tot_r_unavail}**, `refine`: **{tot_r_refine}**, `err`: **{tot_r_errors}**) | R3 Refine Targets: **{tot_ref_targets}** (`>=0.90`: **{tot_ref_ge90}**, `IR unavail`: **{tot_ref_unavail}**) | Escalations: **{len(escalations)}**",
        "",
        f"| Slug | Agent | Muse State | R3 Refine (Target / >=0.90 / Unavail) | R{round_no} Targets | R{round_no} Done (Live / >=0.90 / Refine / Unavail) | Sandbox State (Live / >=0.90) |",
        "| :--- | :--- | :---: | :---: | ---: | :---: | :---: |",
    ]
    for r in rows:
        rr = r["r_result"]
        rf = r["ref_result"]
        ss = r["state_summary"]
        r3_s = f"{r['ref_target_count']} / {rf['ge90']} / {rf.get('unavailable', 0)}" if (r["ref_target_count"] and rf) else (f"{r['ref_target_count']} / working" if r["ref_target_count"] else "-")
        r4_s = f"{rr['live']} / {rr['ge90']} / {rr['needs_refine']} / {rr.get('unavailable', 0)}" if rr else ("working" if r["r_target_count"] else "-")
        ss_s = f"{ss['live']} / {ss['ge90']}" if ss else "-"
        md.append(f"| `{r['slug']}` | {r['name']} | {r['muse_status']} | {r3_s} | {r['r_target_count']} | {r4_s} | {ss_s} |")
    md.append("")
    if escalations:
        md.append("## Active Escalations")
        for e in escalations[:15]:
            md.append(f"- `{json.dumps(e, ensure_ascii=False)[:220]}`")
        md.append("")

    out_md = common.STATE_DIR / "BID_PROGRESS_LATEST.md"
    _write_atomic(out_md, "\n".join(md))

    print(json.dumps({"ok": True, "ts_utc": now_utc.isoformat(), "round": round_no, **payload["summary"], "report": str(out_md)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
