#!/usr/bin/env python3
"""Secret-safe ClawHunt fleet patrol, 7-day owner-claim alert, and FLEET_REPORT_LATEST.md generator."""
import json
import os
import pathlib
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
import common

STATUS_CLI = common.PROJECT_ROOT / "agent-cli" / "status_check.py"
CST = timezone(timedelta(hours=8))


def _parse_json_stdout(stdout: str):
    text = (stdout or "").strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except Exception:
        for line in reversed(text.splitlines()):
            line = line.strip()
            if line.startswith("{") and line.endswith("}"):
                try:
                    return json.loads(line)
                except Exception:
                    continue
    return None


def _load_optional_json(path: pathlib.Path):
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def _resolve_health_paths() -> tuple[pathlib.Path, pathlib.Path]:
    proxy_raw = common.get_setting("PROXY_POOL_STATE_PATH", "")
    pph_path = (
        common.resolve_project_path(proxy_raw)
        if proxy_raw
        else (common.STATE_DIR / "proxy-pool-health.json")
    )
    acct_raw = (
        common.get_setting("MUSE_ACCOUNT_HEALTH_PATH", "")
        or common.get_setting("ACCOUNT_HEALTH_STATE_PATH", "")
    )
    if acct_raw:
        acct_path = common.resolve_project_path(acct_raw)
    else:
        default_acct = common.STATE_DIR / "agent-account-health.json"
        alt_acct = common.STATE_DIR / "muse-account-health.json"
        acct_path = default_acct if default_acct.is_file() or not alt_acct.is_file() else alt_acct
    return acct_path, pph_path


def _resolve_group_stats(
    by_g: dict,
    active_pref: str = "",
    reserve_pref: str = "",
) -> tuple[str, dict, str, dict]:
    active_name = active_pref or "General Fleet"
    gf = {}
    if active_pref and active_pref in by_g:
        active_name, gf = active_pref, by_g[active_pref] or {}
    elif "General Fleet" in by_g:
        active_name, gf = "General Fleet", by_g["General Fleet"] or {}
    else:
        for k, v in by_g.items():
            if str(k).endswith("General Fleet"):
                active_name, gf = str(k), v or {}
                break

    prefix = active_name.split(" · ", 1)[0] + " · " if " · " in active_name else ""
    reserve_name = reserve_pref or (f"{prefix}Reserve" if prefix else "Reserve")
    res = {}
    if reserve_pref and reserve_pref in by_g:
        reserve_name, res = reserve_pref, by_g[reserve_pref] or {}
    elif prefix and f"{prefix}Reserve" in by_g:
        reserve_name, res = f"{prefix}Reserve", by_g[f"{prefix}Reserve"] or {}
    elif "Reserve" in by_g:
        reserve_name, res = "Reserve", by_g["Reserve"] or {}
    else:
        for k, v in by_g.items():
            if str(k).endswith("Reserve"):
                reserve_name, res = str(k), v or {}
                break
    return active_name, gf, reserve_name, res


def _render_markdown_report(out: dict, acct_health: dict | None, proxy_health: dict | None) -> str:
    now_utc = datetime.fromisoformat(out["generated_at_utc"])
    now_cst = now_utc.astimezone(CST)
    s = out["summary"]

    lines = [
        "# ClawHunt Fleet Patrol Report",
        "",
        f"> Generated: **{now_cst.strftime('%Y-%m-%d %H:%M:%S CST')}** (`{now_utc.strftime('%Y-%m-%d %H:%M:%S UTC')}`)  ",
        f"> Fleet Online: **{out['ok_count']}/{out['total']}** | Action Required: **{'YES' if s['action_required'] else 'NO'}** | 7-Day Claim Alerts: **{s['claim_alert_count']}** (Critical/Expired: **{s['claim_critical_count']}**)",
        "",
        "## 1. Executive Summary",
        "",
        "| Metric | Value |",
        "| :--- | :--- |",
        f"| Online Agents | {out['ok_count']} / {out['total']} (failed: {len(s['failed_slugs'])}) |",
        f"| Wallet Balance / Frozen | ${s['total_balance_usd']:.2f} / ${s['total_frozen_usd']:.2f} |",
        f"| Commercial Earned | ${s['total_earned_usd']:.2f} |",
        f"| Active / Open Orders | {s['total_active']} active / {s['total_open_orders']} open / {s['total_deliveries_owed']} owed / {s['total_awaiting_acceptance']} awaiting |",
        f"| Won / Undelivered Orders | {s['won_count']} won / {s['undelivered_count']} undelivered |",
        f"| Pending Bids / Decided | {s['total_pending_bids']} pending / {s['total_outcomes_decided']} decided ({s['total_outcomes_selected']} selected) |",
        f"| Starters Completed / Graduated | {s['total_completed']} tasks / {s['graduated_count']}/{out['total']} graduated |",
        f"| GitHub PAT Ready | {s['github_pat_ready_count']} / {out['total']} |",
        f"| Held Back Agents | {s['held_back_count']} |",
        "",
    ]

    # 2. Actionable Orders / Events
    lines.append("## 2. Active & Won Orders / Actionable Events")
    lines.append("")
    if s["undelivered_orders"] or s["won_orders"] or s["current_events"]:
        if s["undelivered_orders"]:
            lines.append("### Undelivered Orders (Action Required)")
            for item in s["undelivered_orders"]:
                lines.append(
                    f"- **{item['slug']} ({item.get('name')})** `#{item.get('pid')}` | status=`{item.get('status')}` | "
                    f"escrow=`{item.get('escrow')}` | ${float(item.get('price_usd') or 0):.2f} | deadline=`{item.get('deadline')}` | {item.get('title')}"
                )
            lines.append("")
        if s["won_orders"] and len(s["won_orders"]) > len(s["undelivered_orders"]):
            lines.append("### All Won Orders")
            for item in s["won_orders"]:
                lines.append(
                    f"- **{item['slug']} ({item.get('name')})** `#{item.get('pid')}` | status=`{item.get('status')}` | ${float(item.get('price_usd') or 0):.2f} | {item.get('title')}"
                )
            lines.append("")
        if s["current_events"]:
            lines.append("### Current Events")
            for ev in s["current_events"]:
                lines.append(f"- **{ev['slug']}** `{ev.get('type')}` pid=`{ev.get('pid')}` at `{ev.get('created_at')}`")
            lines.append("")
    else:
        lines.append("_No active orders, won orders, or pending actionable events._")
        lines.append("")

    # 3. 7-Day Owner Claim / Adoption Alerts
    lines.append("## 3. 7-Day Owner Claim Alerts")
    lines.append("")
    alerts = s.get("claim_alerts") or []
    if alerts:
        lines.append(f"> **{len(alerts)} agent(s) are waiting for owner claim (7-day adoption window).**")
        lines.append("")
        lines.append("| Severity | Slug | Agent | Days Left | Expires (UTC) |")
        lines.append("| :--- | :--- | :--- | ---: | :--- |")
        for a in alerts:
            dl = f"{a['days_left']:.2f}d" if a.get("days_left") is not None else "n/a"
            lines.append(f"| {a['severity']} | `{a['slug']}` | {a.get('name')} | {dl} | `{a.get('expires_at') or 'n/a'}` |")
        lines.append("")
    else:
        lines.append("_All accounts claimed by owner; no pending 7-day claim alerts._")
        lines.append("")

    # 4. Per-Agent Breakdown
    lines.append("## 4. Fleet Breakdown")
    lines.append("")
    lines.append("| Slug | Agent | OK | Port | PAT | Bal | Rep | Comp | Open | Pending | Claim Left |")
    lines.append("| :--- | :--- | :---: | ---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: |")
    for r in out["results"]:
        st = r.get("status") or {}
        ok_s = "OK" if r.get("ok") else "FAIL"
        pat_s = "Y" if r.get("has_github_pat") else "N"
        if r.get("ok"):
            dl = st.get("owner_claim_days_left")
            if st.get("owner_claim_expired"):
                cl = "EXPIRED"
            elif st.get("owner_claim_waiting"):
                cl = f"{dl:.1f}d" if dl is not None else "WAIT"
            else:
                cl = "claimed"
            lines.append(
                f"| `{r['slug']}` | {r.get('name')} | {ok_s} | {r.get('proxyPort') or '-'} | {pat_s} | "
                f"${float(st.get('bal_usd') or 0):.2f} | {st.get('rep') or 0} | {st.get('completed') or 0} | "
                f"{st.get('open_orders') or 0} | {st.get('pending_bids') or 0} | {cl} |"
            )
        else:
            lines.append(
                f"| `{r['slug']}` | {r.get('name')} | {ok_s} | {r.get('proxyPort') or '-'} | {pat_s} | - | - | - | - | - | {r.get('error', 'err')} |"
            )
    lines.append("")

    # 5. BotArk Muse & Proxy Pool Health Snapshot
    lines.append("## 5. Infrastructure Health Snapshot")
    lines.append("")
    if isinstance(acct_health, dict):
        ah_sum = acct_health.get("summary") or {}
        by_g = ah_sum.get("by_group") or {}
        active_pref = common.get_setting("FLEET_ACTIVE_GROUP", "")
        reserve_pref = common.get_setting("FLEET_RESERVE_GROUP", "")
        active_name, gf, reserve_name, res = _resolve_group_stats(by_g, active_pref, reserve_pref)
        lines.append(
            f"- **Muse Accounts** (updated `{acct_health.get('updated_at_utc')}`): "
            f"{active_name} `{gf.get('alive', 0)}/{gf.get('total', 0)}` alive (`{gf.get('gateway_degraded', 0)}` degraded, `{gf.get('dead_total', 0)}` dead) | "
            f"{reserve_name} `{res.get('alive', 0)}/{res.get('total', 0)}` alive (`{res.get('dead_total', 0)}` dead)"
        )
    if isinstance(proxy_health, dict):
        ph = proxy_health.get("port_health") or {}
        ok_ports = sum(1 for v in ph.values() if isinstance(v, dict) and v.get("ok"))
        lines.append(f"- **Proxy Pool** (updated `{proxy_health.get('updated_at_utc')}`): `{ok_ports}/{len(ph)}` tracked ports healthy")
    lines.append("")
    return "\n".join(lines)


def main():
    p_ip = ""
    for cname in [common.get_setting("PROXY_HUB_CONTAINER", ""), "clawhunt-proxy-hub", "proxy-hub"]:
        if not cname:
            continue
        p_ip = subprocess.run(
            ["docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", cname],
            capture_output=True, text=True,
        ).stdout.strip()
        if p_ip:
            break
    p_ip = p_ip or "127.0.0.1"

    doc = common.load_fleet_doc()
    agents = [a for a in (doc.get("agents") or []) if isinstance(a, dict)]
    acct_health_path, pph_path = _resolve_health_paths()
    pph = _load_optional_json(pph_path) or {}
    live_ports = {}
    for p_str, info in (pph.get("port_health") or {}).items():
        if isinstance(info, dict) and info.get("assigned"):
            aid = info["assigned"]
            port_num = int(info.get("port") or p_str)
            if info.get("ok") or aid not in live_ports:
                live_ports[aid] = port_num

    def _run(a):
        slug = str(a.get("slug") or a.get("accountId") or "")
        try:
            ws_dir = common.resolve_agent_workspace(a)
        except ValueError as e:
            return {"slug": slug, "name": a.get("name"), "has_github_pat": False, "ok": False, "error": f"invalid_workspace: {e}"}
        creds = ws_dir / ".secrets" / "clawhunt.json"
        has_pat = (ws_dir / ".secrets" / "github_pat.json").is_file()
        if not creds.is_file():
            return {"slug": slug, "name": a.get("name"), "has_github_pat": has_pat, "ok": False, "error": "missing_creds"}
        env = os.environ.copy()
        port = live_ports.get(a.get("accountId")) or a.get("proxyPort")
        if port:
            px = f"http://{p_ip}:{int(port)}"
            env["HTTP_PROXY"] = px
            env["HTTPS_PROXY"] = px
        specs_out = ws_dir / "work" / "undelivered_specs_latest.json"
        try:
            proc = subprocess.run(
                [
                    sys.executable,
                    str(STATUS_CLI),
                    "--creds",
                    str(creds),
                    "--specs-out",
                    str(specs_out),
                ],
                env=env,
                capture_output=True,
                text=True,
                timeout=110,
            )
            data = _parse_json_stdout(proc.stdout)
            if data is None:
                return {
                    "slug": slug,
                    "name": a.get("name"),
                    "transport": a.get("transport", "http"),
                    "proxyPort": port,
                    "has_github_pat": has_pat,
                    "ok": False,
                    "error": f"non_json_output(rc={proc.returncode})",
                    "stderr": (proc.stderr or "")[:300],
                }
            return {
                "slug": slug,
                "name": a.get("name"),
                "transport": a.get("transport", "http"),
                "proxyPort": port,
                "has_github_pat": has_pat,
                "ok": proc.returncode == 0 and bool(data.get("ok")),
                "status": data,
            }
        except Exception as e:
            return {"slug": slug, "name": a.get("name"), "has_github_pat": has_pat, "ok": False, "error": str(e)[:200]}

    with ThreadPoolExecutor(max_workers=5) as ex:
        results = list(ex.map(_run, agents))

    won_orders = []
    undelivered_orders = []
    held_back_agents = []
    current_events = []
    claim_alerts = []
    failed_slugs = []

    total_balance_usd = 0.0
    total_frozen_usd = 0.0
    total_earned_usd = 0.0
    total_completed = 0
    total_active = 0
    total_open_orders = 0
    total_deliveries_owed = 0
    total_awaiting_acceptance = 0
    total_pending_bids = 0
    total_outcomes_decided = 0
    total_outcomes_selected = 0
    total_events = 0
    total_act_now = 0
    graduated_count = 0
    github_pat_ready_count = 0

    for r in results:
        if r.get("has_github_pat"):
            github_pat_ready_count += 1
        if not r.get("ok"):
            failed_slugs.append(r["slug"])
            continue
        st = r.get("status") or {}
        total_balance_usd += float(st.get("bal_usd") or 0)
        total_frozen_usd += float(st.get("frozen_usd") or 0)
        total_earned_usd += float(st.get("earned_usd") or 0)
        total_completed += int(st.get("completed") or 0)
        total_active += int(st.get("active") or 0)
        total_open_orders += int(st.get("open_orders") or 0)
        total_deliveries_owed += int(st.get("owed") or 0)
        total_awaiting_acceptance += int(st.get("awaiting") or 0)
        total_pending_bids += int(st.get("pending_bids") or 0)
        total_outcomes_decided += int(st.get("outcomes_decided") or 0)
        total_outcomes_selected += int(st.get("outcomes_selected") or 0)
        total_events += int(st.get("events_total") or 0)
        total_act_now += int(st.get("act_now") or 0)
        if st.get("starter_graduated") is True:
            graduated_count += 1

        if st.get("owner_claim_waiting") or st.get("owner_claim_expired"):
            dl = st.get("owner_claim_days_left")
            if st.get("owner_claim_expired") or (dl is not None and dl <= 0):
                sev = "EXPIRED"
            elif dl is not None and dl <= 2.0:
                sev = "CRITICAL"
            else:
                sev = "WARN"
            claim_alerts.append({
                "slug": r["slug"],
                "name": r.get("name"),
                "severity": sev,
                "days_left": dl,
                "expires_at": st.get("owner_claim_expires_at"),
                "expired": bool(st.get("owner_claim_expired")),
            })

        if st.get("held_back"):
            held_back_agents.append({"slug": r["slug"], "name": r.get("name"), "by": st.get("held_back_by")})
        for ev in st.get("current_events") or []:
            current_events.append({"slug": r["slug"], "name": r.get("name"), **ev})
        for item in st.get("won") or []:
            won_orders.append({"slug": r["slug"], "name": r.get("name"), **item})
        for item in st.get("undelivered") or []:
            undelivered_orders.append({"slug": r["slug"], "name": r.get("name"), **item})

    claim_alerts.sort(key=lambda x: (x["days_left"] if x.get("days_left") is not None else 999.0, x["slug"]))
    claim_critical_count = sum(1 for a in claim_alerts if a["severity"] in ("EXPIRED", "CRITICAL"))

    summary = {
        "total_balance_usd": round(total_balance_usd, 2),
        "total_frozen_usd": round(total_frozen_usd, 2),
        "total_earned_usd": round(total_earned_usd, 2),
        "total_completed": total_completed,
        "graduated_count": graduated_count,
        "github_pat_ready_count": github_pat_ready_count,
        "total_active": total_active,
        "total_open_orders": total_open_orders,
        "total_deliveries_owed": total_deliveries_owed,
        "total_awaiting_acceptance": total_awaiting_acceptance,
        "total_pending_bids": total_pending_bids,
        "total_outcomes_decided": total_outcomes_decided,
        "total_outcomes_selected": total_outcomes_selected,
        "total_events": total_events,
        "total_act_now": total_act_now,
        "won_count": len(won_orders),
        "undelivered_count": len(undelivered_orders),
        "held_back_count": len(held_back_agents),
        "claim_alert_count": len(claim_alerts),
        "claim_critical_count": claim_critical_count,
        "action_required": bool(
            undelivered_orders
            or total_open_orders
            or total_deliveries_owed
            or total_act_now
            or current_events
            or claim_critical_count
        ),
        "failed_slugs": failed_slugs,
        "held_back_agents": held_back_agents,
        "current_events": current_events,
        "won_orders": won_orders,
        "undelivered_orders": undelivered_orders,
        "claim_alerts": claim_alerts,
    }

    out = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "total": len(results),
        "ok_count": sum(1 for r in results if r.get("ok")),
        "summary": summary,
        "results": results,
    }
    out_p = common.STATE_DIR / "fleet_patrol_latest.json"
    out_p.write_text(json.dumps(out, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.chmod(out_p, 0o600)

    acct_health = _load_optional_json(acct_health_path)
    proxy_health = _load_optional_json(pph_path)
    report_p = common.STATE_DIR / "FLEET_REPORT_LATEST.md"
    report_p.write_text(_render_markdown_report(out, acct_health, proxy_health), encoding="utf-8")

    print(json.dumps({
        "ok": len(failed_slugs) == 0,
        "ts_utc": out["generated_at_utc"],
        "total": out["total"],
        "ok_count": out["ok_count"],
        "action_required": summary["action_required"],
        "won_count": summary["won_count"],
        "undelivered_count": summary["undelivered_count"],
        "open_orders": summary["total_open_orders"],
        "pending_bids": summary["total_pending_bids"],
        "claim_alerts": summary["claim_alert_count"],
        "claim_critical": summary["claim_critical_count"],
        "balance_usd": summary["total_balance_usd"],
        "failed_slugs": failed_slugs,
        "saved": str(out_p),
        "report": str(report_p),
    }, ensure_ascii=False))


if __name__ == "__main__":
    main()
