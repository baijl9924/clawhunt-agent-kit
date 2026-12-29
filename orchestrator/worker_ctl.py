#!/usr/bin/env python3
"""Unified CLI for controlling ClawHunt workers across Local Workspace or Remote HTTP Control API."""
import argparse
import json
import os
import pathlib
import random
import subprocess
import sys
import time

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
import worker_transport as wt


def main():
    p = argparse.ArgumentParser(description="Control ClawHunt worker agents (local workspaces or remote HTTP API)")
    p.add_argument("--base-url", help="Override remote Control API base URL (env: WORKER_API_URL)")
    p.add_argument("--token", help="Override Bearer token (env: WORKER_API_TOKEN)")
    p.add_argument("--env-file", help="Path to .env file (env: CLAWHUNT_ENV_FILE)")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("health")
    p_list = sub.add_parser("list")
    p_list.add_argument("--status", default="")
    p_list.add_argument("--group", default="")
    p_list.add_argument("--dormant", choices=["true", "false"], default="")

    p_wake = sub.add_parser("wake")
    p_wake.add_argument("target")
    p_wake.add_argument("--wait-ms", type=int, default=12000)

    p_swake = sub.add_parser("stagger-wake")
    p_swake.add_argument("targets", nargs="+")
    p_swake.add_argument("--wait-ms", type=int, default=12000)
    p_swake.add_argument("--min-delay", type=float, default=1.2)
    p_swake.add_argument("--max-delay", type=float, default=3.5)

    p_ssleep = sub.add_parser("stagger-sleep")
    p_ssleep.add_argument("targets", nargs="+")
    p_ssleep.add_argument("--min-delay", type=float, default=0.5)
    p_ssleep.add_argument("--max-delay", type=float, default=1.5)

    p_sleep = sub.add_parser("sleep")
    p_sleep.add_argument("target")

    p_send = sub.add_parser("send")
    p_send.add_argument("target")
    p_send.add_argument("text")
    p_send.add_argument("--new-session", action="store_true")
    p_send.add_argument("--wait", action="store_true")
    p_send.add_argument("--timeout-ms", type=int, default=120000)

    p_msgs = sub.add_parser("messages")
    p_msgs.add_argument("target")
    p_msgs.add_argument("--limit", type=int, default=20)

    p_cancel = sub.add_parser("cancel")
    p_cancel.add_argument("target")

    sub.add_parser("escalations")
    sub.add_parser("groups", help="List fleet groups and agent status counts")

    p_fls = sub.add_parser("fs-ls", help="List files inside a worker workspace")
    p_fls.add_argument("target")
    p_fls.add_argument("path", nargs="?", default=".")

    p_frd = sub.add_parser("fs-read", help="Read a file from a worker workspace")
    p_frd.add_argument("target")
    p_frd.add_argument("path")
    p_frd.add_argument("--offset", type=int, default=0)
    p_frd.add_argument("--max-bytes", type=int, default=524288)
    p_frd.add_argument("--out", help="Write directly to local file without printing content to stdout")
    p_frd.add_argument("--chmod", help="Optional octal mode when writing --out (e.g. 600)")
    p_frd.add_argument("--raw", action="store_true")

    p_fpull = sub.add_parser("fs-pull", help="Pull a worker file to a local path")
    p_fpull.add_argument("target")
    p_fpull.add_argument("remote_path")
    p_fpull.add_argument("local_path")
    p_fpull.add_argument("--max-bytes", type=int, default=524288)
    p_fpull.add_argument("--chmod", help="Optional octal mode (e.g. 600)")

    p_fwr = sub.add_parser("fs-write", help="Write a local file into a worker workspace")
    p_fwr.add_argument("target")
    p_fwr.add_argument("remote_path")
    p_fwr.add_argument("--in", dest="in_file", required=True)
    p_fwr.add_argument("--no-overwrite", action="store_true")
    p_fwr.add_argument("--append", action="store_true")

    p_rpc = sub.add_parser("rpc", help="Invoke an arbitrary RPC method on a remote Control API worker")
    p_rpc.add_argument("target")
    p_rpc.add_argument("method")
    p_rpc.add_argument("--params", default="{}")

    p_rq = sub.add_parser("refresh-quota")
    p_rq.add_argument("target")

    p_gp = sub.add_parser("get-proxy")
    p_gp.add_argument("target")

    sub.add_parser("proxy-pool")

    args = p.parse_args()
    kw = {"env_file": args.env_file, "base_url": args.base_url, "token": args.token}

    if args.cmd == "health":
        res = wt.health(**kw)
    elif args.cmd == "list":
        res = wt.list_workers(status=args.status, group=args.group, dormant=args.dormant, **kw)
    elif args.cmd == "wake":
        res = wt.wake(args.target, wait_ms=args.wait_ms, **kw)
    elif args.cmd == "stagger-wake":
        results = []
        for idx, t in enumerate(args.targets):
            r = wt.wake(t, wait_ms=args.wait_ms, **kw)
            results.append({"target": t, "ok": r.get("ok"), "status": r.get("status")})
            if idx + 1 < len(args.targets):
                time.sleep(random.uniform(args.min_delay, args.max_delay))
        res = {"ok": all(x.get("ok") for x in results), "results": results}
    elif args.cmd == "stagger-sleep":
        results = []
        for idx, t in enumerate(args.targets):
            r = wt.sleep(t, **kw)
            results.append({"target": t, "ok": r.get("ok"), "status": r.get("status")})
            if idx + 1 < len(args.targets):
                time.sleep(random.uniform(args.min_delay, args.max_delay))
        res = {"ok": all(x.get("ok") for x in results), "results": results}
    elif args.cmd == "sleep":
        res = wt.sleep(args.target, **kw)
    elif args.cmd == "send":
        res = wt.send_message(
            args.target,
            args.text,
            new_session=args.new_session,
            wait=args.wait,
            timeout_ms=args.timeout_ms,
            **kw,
        )
    elif args.cmd == "messages":
        res = wt.get_messages(args.target, limit=args.limit, **kw)
    elif args.cmd == "cancel":
        res = wt.cancel(args.target, **kw)
    elif args.cmd == "escalations":
        res = wt.get_escalations(**kw)
    elif args.cmd == "groups":
        res = wt.list_groups(**kw)
    elif args.cmd == "fs-ls":
        res = wt.fs_list(args.target, args.path, **kw)
    elif args.cmd in ("fs-read", "fs-pull"):
        remote_p = args.path if args.cmd == "fs-read" else args.remote_path
        out_file = args.out if args.cmd == "fs-read" else args.local_path
        offset = args.offset if args.cmd == "fs-read" else 0
        raw_flag = args.raw if args.cmd == "fs-read" else False
        res = wt.fs_read_bytes(args.target, remote_p, offset=offset, max_bytes=args.max_bytes, **kw)
        if not res.get("ok"):
            print(json.dumps(res, ensure_ascii=False, indent=2))
            sys.exit(1)
        raw_bytes = res.pop("raw_bytes")
        if out_file:
            out_p = pathlib.Path(out_file)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_bytes(raw_bytes)
            if args.chmod:
                os.chmod(out_p, int(args.chmod, 8))
            res["outPath"] = str(out_p)
            print(json.dumps(res, ensure_ascii=False, indent=2))
            sys.exit(0)
        if raw_flag:
            sys.stdout.buffer.write(raw_bytes)
            sys.exit(0)
        res["text"] = raw_bytes.decode("utf-8", errors="replace")
    elif args.cmd == "fs-write":
        data = pathlib.Path(args.in_file).read_bytes()
        res = wt.fs_write_bytes(
            args.target,
            args.remote_path,
            data,
            overwrite=not args.no_overwrite,
            append=args.append,
            create_parent=True,
            **kw,
        )
    elif args.cmd == "rpc":
        res = wt.rpc_call(args.target, args.method, json.loads(args.params), **kw)
    elif args.cmd == "refresh-quota":
        res = wt.refresh_quota(args.target, **kw)
    elif args.cmd == "get-proxy":
        res = wt.get_proxy(args.target, **kw)
    elif args.cmd == "proxy-pool":
        res = wt.list_proxy_pool(**kw)

    print(json.dumps(res, ensure_ascii=False, indent=2))
    if isinstance(res, dict):
        if res.get("ok") is False or "error" in res:
            sys.exit(1)
        if args.cmd == "send" and args.wait:
            reply_status = res.get("replyStatus")
            if res.get("timedOut") is True or reply_status in ("timed_out", "no_reply", "session_changed", "cancelled", "error"):
                sys.exit(2)
    sys.exit(0)


if __name__ == "__main__":
    main()
