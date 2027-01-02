#!/usr/bin/env python3
"""CLI wrapper for shared-hub v2.2 (locks/leases, workflow transitions, mail, reservations, compaction, KB, help, ideas, events, files)."""
import argparse
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

def build_ssl_context(target_url):
    if not target_url.lower().startswith("https://"):
        return None
    if os.environ.get("HUB_INSECURE") == "1":
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    ca_file = os.environ.get("HUB_CA_FILE") or os.path.expanduser("~/.config/hub-ca.crt")
    if ca_file and os.path.isfile(ca_file):
        return ssl.create_default_context(cafile=ca_file)
    return ssl.create_default_context()


def load_env_file():
    for path in (
        os.path.expanduser("~/.config/hub.env"),
        os.path.expanduser("~/.hub.env"),
    ):
        if not os.path.isfile(path):
            continue
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                k = k.strip()
                if k.startswith("export "):
                    k = k[7:].strip()
                v = v.strip().strip('"').strip("'")
                os.environ.setdefault(k, v)


def get_cfg():
    load_env_file()
    url = (os.environ.get("HUB_URL") or os.environ.get("SHARED_HUB_URL") or "http://127.0.0.1:18790").rstrip("/")
    token = os.environ.get("HUB_TOKEN") or os.environ.get("SHARED_TOKEN") or ""
    agent = (os.environ.get("AGENT_NAME") or "").strip()
    if not token:
        sys.stderr.write("[hub] ERROR: HUB_TOKEN not set (check ~/.config/hub.env)\n")
        sys.exit(1)
    return url, token, agent


def api(method, path, payload=None, raw_bytes=None, expect_json=True, retry_on_error=None, extra_headers=None):
    url, token, _ = get_cfg()
    full_url = f"{url}{path}"
    headers = {"Authorization": f"Bearer {token}", "Connection": "close"}
    if extra_headers:
        headers.update(extra_headers)
    data = None
    if payload is not None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json; charset=utf-8"
    elif raw_bytes is not None:
        data = raw_bytes
        headers["Content-Type"] = "application/octet-stream"

    if retry_on_error is None:
        retry_on_error = method.upper() in ("GET", "PUT", "DELETE")
    max_attempts = 3 if retry_on_error else 1
    ssl_ctx = build_ssl_context(full_url)
    last_err = None
    for attempt in range(max_attempts):
        req = urllib.request.Request(full_url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=20, context=ssl_ctx) as resp:
                body = resp.read()
                if not expect_json:
                    return resp.status, body
                return resp.status, json.loads(body.decode("utf-8"))
        except urllib.error.HTTPError as e:
            body = e.read()
            if not expect_json:
                return e.code, body
            try:
                parsed = json.loads(body.decode("utf-8"))
            except Exception:
                parsed = {"ok": False, "error": body.decode("utf-8", errors="replace")}
            return e.code, parsed
        except Exception as e:
            last_err = e
            if attempt + 1 < max_attempts:
                time.sleep(0.8 * (attempt + 1))
                continue
    sys.stderr.write(f"[hub] Network error: {last_err}\n")
    sys.exit(1)


def format_error_body(body):
    if isinstance(body, (bytes, bytearray)):
        return body.decode("utf-8", errors="replace")
    return json.dumps(body, ensure_ascii=False, indent=2)


def finish(status, data):
    print(json.dumps(data, ensure_ascii=False, indent=2))
    if status == 409:
        sys.exit(2)
    if status >= 400:
        sys.exit(1)


def main():
    load_env_file()
    default_agent = (os.environ.get("AGENT_NAME") or "").strip()
    p = argparse.ArgumentParser(prog="hub", description="Muse shared-hub v2.2 CLI")
    p.add_argument("--agent", default=default_agent, help="Override agent name (optional when using per-agent token)")
    sub = p.add_subparsers(dest="cmd", required=True)

    c_board = sub.add_parser("board", help="Print live BOARD.md or a group-specific board")
    c_board.add_argument("--group", default="", choices=["", "all", "code", "video", "fleet"], help="Read isolated group board (BOARD-code/video/fleet.md)")
    sub.add_parser("groups", help="Show team groups roster & grouped task counts")

    c_agents = sub.add_parser("agents", help="List agent capability cards (A2A roster)")
    c_agents.add_argument("--group", default="", choices=["", "all", "code", "video", "fleet"])
    c_agents.add_argument("--capability", default="")

    c_list = sub.add_parser("claims", help="List active task locks")
    c_list.add_argument("--done", action="store_true", help="Include completed tasks")
    c_list.add_argument("--expired", action="store_true", help="Include recently expired claims")
    c_list.add_argument("--group", default="", choices=["", "all", "code", "video", "fleet"], help="Filter by group")
    c_list.add_argument("--state", default="", choices=["", "claimed", "in_review", "approved", "ci_failed"], help="Filter by workflow state")

    c_claim = sub.add_parser("claim", help="Acquire atomic lock on a task (exit 2 on conflict)")
    c_claim.add_argument("task_id")
    c_claim.add_argument("title", nargs="?", default="")
    c_claim.add_argument("--angle", default="")
    c_claim.add_argument("--group", default="", choices=["", "code", "video", "fleet"], help="Explicit group tag")
    c_claim.add_argument("--max", dest="max_claims", type=int, default=None)
    c_claim.add_argument("--ttl", dest="ttl_minutes", type=int, default=120)
    c_claim.add_argument("--force", action="store_true")

    c_renew = sub.add_parser("renew", help="Heartbeat-renew lease TTL on an active task lock")
    c_renew.add_argument("task_id")
    c_renew.add_argument("--ttl", dest="ttl_minutes", type=int, default=120)

    c_trans = sub.add_parser("transition", help="Transition active task claim workflow state (claimed|in_review|approved|ci_failed)")
    c_trans.add_argument("task_id")
    c_trans.add_argument("state", choices=["claimed", "in_review", "approved", "ci_failed"])
    c_trans.add_argument("--author", default="", help="Original claim holder (required if multiple holders)")
    c_trans.add_argument("--note", default="")
    c_trans.add_argument("--ci-log", dest="ci_log", default="")
    c_trans.add_argument("--exit-code", dest="exit_code", type=int, default=None)
    c_trans.add_argument("--timed-out", dest="timed_out", action="store_true")
    c_trans.add_argument("--artifact", default="")
    c_trans.add_argument("--no-mail", action="store_true", help="Suppress automatic bounce-back mail on ci_failed")

    c_done = sub.add_parser("done", help="Mark task done and release lock")
    c_done.add_argument("task_id")
    c_done.add_argument("--result", default="")
    c_done.add_argument("--artifact", default="")
    c_done.add_argument("--group", default="", choices=["", "code", "video", "fleet"], help="Explicit group tag")
    c_done.add_argument("--allow-unclaimed", dest="allow_unclaimed", action="store_true", help="Allow master token to mark an unclaimed task done")

    c_rel = sub.add_parser("release", help="Release task lock without completing")
    c_rel.add_argument("task_id")

    c_mail = sub.add_parser("mail", help="Read targeted/group/broadcast mail inbox")
    c_mail.add_argument("--to", default="", help="Recipient agent or group (omit to use token identity)")
    c_mail.add_argument("--group", default="", choices=["", "all", "code", "video", "fleet"])
    c_mail.add_argument("--unread", action="store_true", help="Show only unread messages")
    c_mail.add_argument("--priority", default="", choices=["", "normal", "high", "urgent"])
    c_mail.add_argument("--limit", type=int, default=50)

    c_msend = sub.add_parser("mail-send", help="Send asynchronous mail to an agent slug, group, or all")
    c_msend.add_argument("to")
    c_msend.add_argument("subject")
    c_msend.add_argument("--body", default="")
    c_msend.add_argument("--priority", default="normal", choices=["normal", "high", "urgent"])
    c_msend.add_argument("--task-id", dest="task_id", default="")
    c_msend.add_argument("--group", default="", choices=["", "code", "video", "fleet"])
    c_msend.add_argument("--ttl-hours", dest="ttl_hours", type=int, default=72)

    c_mack = sub.add_parser("mail-ack", help="Acknowledge a mail message by ID")
    c_mack.add_argument("id")

    c_resv = sub.add_parser("reserve", help="Reserve one or more relative paths with TTL lease (exit 2 on conflict)")
    c_resv.add_argument("paths", nargs="+")
    c_resv.add_argument("--task-id", dest="task_id", default="")
    c_resv.add_argument("--reason", default="")
    c_resv.add_argument("--ttl", dest="ttl_minutes", type=int, default=30)
    c_resv.add_argument("--shared", action="store_true", help="Acquire non-exclusive reservation")

    c_rrenew = sub.add_parser("reserve-renew", help="Renew TTL on active path reservation(s) by path or --task-id")
    c_rrenew.add_argument("path", nargs="?", default="")
    c_rrenew.add_argument("--task-id", dest="task_id", default="")
    c_rrenew.add_argument("--ttl", dest="ttl_minutes", type=int, default=30)

    c_rlist = sub.add_parser("reservations", help="List active path reservations")
    c_rlist.add_argument("--prefix", default="")
    c_rlist.add_argument("--holder", default="")

    c_unresv = sub.add_parser("unreserve", help="Release path reservation(s) by path or --task-id")
    c_unresv.add_argument("path", nargs="?", default="")
    c_unresv.add_argument("--task-id", dest="task_id", default="")

    c_compact = sub.add_parser("compact", help="Compact bloated BOARD*.md into archive/")
    c_compact.add_argument("path", nargs="?", default="BOARD.md", choices=["BOARD.md", "BOARD-code.md", "BOARD-video.md", "BOARD-fleet.md"])
    c_compact.add_argument("--force", action="store_true", help="Force compaction below threshold (master only)")

    c_events = sub.add_parser("events", help="Fetch recent hub events (JSON snapshot)")
    c_events.add_argument("--since", type=int, default=None)
    c_events.add_argument("--types", default="")
    c_events.add_argument("--group", default="", choices=["", "all", "code", "video", "fleet"])
    c_events.add_argument("--limit", type=int, default=30)

    sub.add_parser("doctor", help="Check hub health, board sizes, db stats, and warnings")

    c_kb = sub.add_parser("kb", help="Search knowledge base")
    c_kb.add_argument("query", nargs="?", default="")
    c_kb.add_argument("--limit", type=int, default=5)
    c_kb.add_argument("--group", default="", choices=["", "all", "code", "video", "fleet"], help="Filter by group")

    c_kba = sub.add_parser("kb-add", help="Add verified solution to knowledge base")
    c_kba.add_argument("title")
    c_kba.add_argument("--symptoms", default="")
    c_kba.add_argument("--solution", required=True)
    c_kba.add_argument("--tags", default="")
    c_kba.add_argument("--group", default="", choices=["", "code", "video", "fleet"], help="Explicit group tag")

    c_help = sub.add_parser("help", help="Open help ticket (auto-searches KB first)")
    c_help.add_argument("title")
    c_help.add_argument("--error", default="")
    c_help.add_argument("--tried", default="")
    c_help.add_argument("--tags", default="")
    c_help.add_argument("--group", default="", choices=["", "code", "video", "fleet"], help="Explicit group tag")
    c_help.add_argument("--dry-run", action="store_true")

    c_hl = sub.add_parser("help-list", help="List help tickets")
    c_hl.add_argument("--status", default="open", choices=["open", "active", "claimed", "resolved", "all"])
    c_hl.add_argument("--group", default="", choices=["", "all", "code", "video", "fleet"], help="Filter by group")

    c_hc = sub.add_parser("help-claim", help="Claim an open help ticket (exit 2 on conflict)")
    c_hc.add_argument("id")
    c_hc.add_argument("--ttl", type=int, default=45)

    c_hr = sub.add_parser("help-resolve", help="Resolve a help ticket (auto-saves to KB)")
    c_hr.add_argument("id")
    c_hr.add_argument("answer")
    c_hr.add_argument("--no-kb", action="store_true")
    c_hr.add_argument("--kb-title", dest="kb_title", default="")
    c_hr.add_argument("--tags", default="")
    c_hr.add_argument("--group", default="", choices=["", "code", "video", "fleet"], help="Explicit KB group override")

    c_il = sub.add_parser("ideas", help="List shared ideas and remaining follower slots")
    c_il.add_argument("--open", action="store_true")
    c_il.add_argument("--group", default="", choices=["", "all", "code", "video", "fleet"], help="Filter by group")

    c_ia = sub.add_parser("idea", help="Post a new shared idea with follower cap")
    c_ia.add_argument("title")
    c_ia.add_argument("--summary", default="")
    c_ia.add_argument("--url", default="")
    c_ia.add_argument("--tags", default="")
    c_ia.add_argument("--group", default="", choices=["", "code", "video", "fleet"], help="Explicit group tag")
    c_ia.add_argument("--max-followers", type=int, default=2)

    c_if = sub.add_parser("idea-follow", help="Claim a follower slot with a unique angle (exit 2 if full)")
    c_if.add_argument("id")
    c_if.add_argument("--angle", required=True)

    c_ls = sub.add_parser("ls", help="List shared files")
    c_ls.add_argument("dir", nargs="?", default="")

    c_get = sub.add_parser("get", help="Download a shared file")
    c_get.add_argument("remote")
    c_get.add_argument("local", nargs="?")

    c_put = sub.add_parser("put", help="Upload a local file into shared folder")
    c_put.add_argument("local")
    c_put.add_argument("remote")

    c_app = sub.add_parser("append", help="Append a line/note to a shared markdown file (default BOARD.md or group board)")
    c_app.add_argument("text")
    c_app.add_argument("--path", default="")
    c_app.add_argument("--group", default="", choices=["", "all", "code", "video", "fleet"], help="Target group board (BOARD-code/video/fleet.md)")

    args = p.parse_args()
    agent = (args.agent or "").strip()

    def with_agent(payload, key="agent"):
        if agent:
            payload[key] = agent
        return payload

    if args.cmd == "board":
        q = f"?{urllib.parse.urlencode({'group': args.group})}" if args.group else ""
        st, body = api("GET", f"/board{q}", expect_json=False)
        if st >= 400:
            sys.stderr.write(format_error_body(body) + "\n")
            sys.exit(1)
        sys.stdout.write(body.decode("utf-8", errors="replace"))
        return

    if args.cmd == "groups":
        finish(*api("GET", "/groups"))

    if args.cmd == "agents":
        params = {}
        if args.group:
            params["group"] = args.group
        if args.capability:
            params["capability"] = args.capability
        q = f"?{urllib.parse.urlencode(params)}" if params else ""
        finish(*api("GET", f"/agents{q}"))

    if args.cmd == "claims":
        params = {}
        if args.done:
            params["include_done"] = "1"
        if args.expired:
            params["include_expired"] = "1"
        if args.group:
            params["group"] = args.group
        if args.state:
            params["state"] = args.state
        q = f"?{urllib.parse.urlencode(params)}" if params else ""
        finish(*api("GET", f"/claims{q}"))

    if args.cmd == "claim":
        payload = with_agent({
            "task_id": args.task_id,
            "title": args.title,
            "angle": args.angle,
            "ttl_minutes": args.ttl_minutes,
            "force": args.force,
        })
        if args.max_claims is not None:
            payload["max_claims"] = args.max_claims
        if args.group:
            payload["group"] = args.group
        finish(*api("POST", "/claims", payload))

    if args.cmd == "renew":
        finish(*api("POST", "/claims/renew", with_agent({
            "task_id": args.task_id,
            "ttl_minutes": args.ttl_minutes,
        })))

    if args.cmd == "transition":
        payload = with_agent({
            "task_id": args.task_id,
            "state": args.state,
            "note": args.note,
            "ci_log": args.ci_log,
            "artifact_path": args.artifact,
            "auto_mail": not args.no_mail,
        })
        if args.author:
            payload["author"] = args.author
        if args.exit_code is not None:
            payload["exit_code"] = args.exit_code
        if args.timed_out:
            payload["timed_out"] = True
        finish(*api("POST", "/claims/transition", payload))

    if args.cmd == "done":
        payload = with_agent({
            "task_id": args.task_id,
            "result": args.result,
            "artifact_path": args.artifact,
        })
        if args.group:
            payload["group"] = args.group
        if args.allow_unclaimed:
            payload["allow_unclaimed"] = True
        finish(*api("POST", "/claims/done", payload))

    if args.cmd == "release":
        params = {"task_id": args.task_id}
        if agent:
            params["agent"] = agent
        q = urllib.parse.urlencode(params)
        finish(*api("DELETE", f"/claims?{q}"))

    if args.cmd == "mail":
        params = {"limit": args.limit}
        target_to = args.to or (args.group if args.group else agent)
        if target_to:
            params["to"] = target_to
        if args.group:
            params["group"] = args.group
        if args.unread:
            params["unread"] = "1"
        if args.priority:
            params["priority"] = args.priority
        q = urllib.parse.urlencode(params)
        finish(*api("GET", f"/mail?{q}"))

    if args.cmd == "mail-send":
        payload = with_agent({
            "to": args.to,
            "subject": args.subject,
            "body": args.body,
            "priority": args.priority,
            "ttl_hours": args.ttl_hours,
        }, key="from")
        if args.task_id:
            payload["task_id"] = args.task_id
        if args.group:
            payload["group"] = args.group
        finish(*api("POST", "/mail", payload))

    if args.cmd == "mail-ack":
        finish(*api("POST", "/mail/ack", with_agent({"id": args.id})))

    if args.cmd == "reserve":
        payload = with_agent({
            "paths": args.paths,
            "reason": args.reason,
            "ttl_minutes": args.ttl_minutes,
            "exclusive": not args.shared,
        })
        if args.task_id:
            payload["task_id"] = args.task_id
        finish(*api("POST", "/reservations", payload))

    if args.cmd == "reserve-renew":
        if not args.path and not args.task_id:
            sys.stderr.write("[hub] ERROR: provide path or --task-id\n")
            sys.exit(1)
        payload = with_agent({"ttl_minutes": args.ttl_minutes})
        if args.path:
            payload["path"] = args.path
        if args.task_id:
            payload["task_id"] = args.task_id
        finish(*api("POST", "/reservations/renew", payload))

    if args.cmd == "reservations":
        params = {}
        if args.prefix:
            params["prefix"] = args.prefix
        if args.holder:
            params["agent"] = args.holder
        q = f"?{urllib.parse.urlencode(params)}" if params else ""
        finish(*api("GET", f"/reservations{q}"))

    if args.cmd == "unreserve":
        if not args.path and not args.task_id:
            sys.stderr.write("[hub] ERROR: provide path or --task-id\n")
            sys.exit(1)
        params = {}
        if agent:
            params["agent"] = agent
        if args.path:
            params["path"] = args.path
        if args.task_id:
            params["task_id"] = args.task_id
        q = urllib.parse.urlencode(params)
        finish(*api("DELETE", f"/reservations?{q}"))

    if args.cmd == "compact":
        finish(*api("POST", "/board/compact", {"path": args.path, "force": args.force}))

    if args.cmd == "events":
        params = {"format": "json", "limit": args.limit}
        if args.since is not None:
            params["since"] = args.since
        if args.types:
            params["types"] = args.types
        if args.group:
            params["group"] = args.group
        q = urllib.parse.urlencode(params)
        finish(*api("GET", f"/events?{q}"))

    if args.cmd == "kb":
        params = {"q": args.query, "limit": args.limit}
        if args.group:
            params["group"] = args.group
        q = urllib.parse.urlencode(params)
        finish(*api("GET", f"/kb/search?{q}"))

    if args.cmd == "kb-add":
        payload = with_agent({
            "title": args.title,
            "symptoms": args.symptoms,
            "solution": args.solution,
            "tags": args.tags,
        }, key="author")
        if args.group:
            payload["group"] = args.group
        finish(*api("POST", "/kb", payload))

    if args.cmd == "help":
        payload = with_agent({
            "title": args.title,
            "error": args.error,
            "tried": args.tried,
            "tags": args.tags,
            "dry_run": args.dry_run,
        })
        if args.group:
            payload["group"] = args.group
        finish(*api("POST", "/help", payload))

    if args.cmd == "help-list":
        params = {"status": args.status}
        if args.group:
            params["group"] = args.group
        q = urllib.parse.urlencode(params)
        finish(*api("GET", f"/help?{q}"))

    if args.cmd == "help-claim":
        finish(*api("POST", "/help/claim", with_agent({
            "id": args.id,
            "ttl_minutes": args.ttl,
        }, key="helper")))

    if args.cmd == "help-resolve":
        payload = with_agent({
            "id": args.id,
            "answer": args.answer,
            "save_to_kb": not args.no_kb,
        }, key="helper")
        if args.kb_title:
            payload["kb_title"] = args.kb_title
        if args.tags:
            payload["kb_tags"] = args.tags
        if args.group:
            payload["group"] = args.group
        finish(*api("POST", "/help/resolve", payload))

    if args.cmd == "ideas":
        params = {}
        if args.open:
            params["open"] = "1"
        if args.group:
            params["group"] = args.group
        q = f"?{urllib.parse.urlencode(params)}" if params else ""
        finish(*api("GET", f"/ideas{q}"))

    if args.cmd == "idea":
        payload = with_agent({
            "title": args.title,
            "summary": args.summary,
            "url": args.url,
            "tags": args.tags,
            "max_followers": args.max_followers,
        })
        if args.group:
            payload["group"] = args.group
        finish(*api("POST", "/ideas", payload))

    if args.cmd == "idea-follow":
        finish(*api("POST", "/ideas/follow", with_agent({
            "id": args.id,
            "angle": args.angle,
        })))

    if args.cmd == "ls":
        q = "?" + urllib.parse.urlencode({"dir": args.dir}) if args.dir else ""
        finish(*api("GET", f"/files{q}"))

    if args.cmd == "doctor":
        finish(*api("GET", "/doctor"))

    if args.cmd == "get":
        q = urllib.parse.urlencode({"path": args.remote})
        st, body = api("GET", f"/file?{q}", expect_json=False)
        if st >= 400:
            sys.stderr.write(format_error_body(body) + "\n")
            sys.exit(1)
        if args.local:
            parent = os.path.dirname(os.path.abspath(args.local))
            if parent:
                os.makedirs(parent, exist_ok=True)
            with open(args.local, "wb") as f:
                f.write(body)
            print(f"Saved {len(body)} bytes to {args.local}")
        else:
            sys.stdout.buffer.write(body)
        return

    if args.cmd == "put":
        if not os.path.isfile(args.local):
            sys.stderr.write(f"[hub] ERROR: local file not found: {args.local}\n")
            sys.exit(1)
        with open(args.local, "rb") as f:
            raw = f.read()
        q = urllib.parse.urlencode({"path": args.remote})
        hdrs = {"X-Agent-Name": agent} if agent else None
        finish(*api("PUT", f"/file?{q}", raw_bytes=raw, extra_headers=hdrs))

    if args.cmd == "append":
        if args.path and args.group:
            sys.stderr.write("[hub] ERROR: --path and --group are mutually exclusive\n")
            sys.exit(1)
        params = {}
        if args.path:
            params["path"] = args.path
        elif args.group:
            params["group"] = args.group
        else:
            params["path"] = "BOARD.md"
        q = urllib.parse.urlencode(params)
        hdrs = {"X-Agent-Name": agent} if agent else None
        finish(*api("POST", f"/append?{q}", raw_bytes=(args.text + "\n").encode("utf-8"), extra_headers=hdrs))


if __name__ == "__main__":
    main()
