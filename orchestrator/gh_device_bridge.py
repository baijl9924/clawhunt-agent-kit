#!/usr/bin/env python3
"""Operator-assisted single-account GitHub CLI Device OAuth coordinator.

Isolation guarantees:
- ZERO passwords or TOTP secrets are sent to worker workspaces or read by this script.
- ZERO automated host-IP batch logins to github.com.
- Operates strictly on ONE fleet agent at a time (`--slug <single_slug>`).
"""
import argparse
import json
import pathlib
import re
import sys

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
import common
import worker_transport as wt


def send_and_read(target: str, text: str, new_session: bool = False, timeout_ms: int = 75000) -> tuple[bool, str, str]:
    sres = wt.send_message(target, text, new_session=new_session, wait=True, timeout_ms=timeout_ms)
    if not isinstance(sres, dict) or not sres.get("ok"):
        err = (sres or {}).get("error") or (sres or {}).get("replyStatus") or "send_failed"
        return False, "", str(err)
    hook_reply = str(((sres.get("hook") or {}).get("reply")) or "").strip()
    if hook_reply:
        return True, hook_reply, ""
    md = wt.get_messages(target, limit=4)
    if not isinstance(md, dict) or not md.get("ok"):
        return False, "", str((md or {}).get("error") or "get_messages_failed")
    bot_msgs = [str(m.get("text") or "") for m in md.get("messages", []) if isinstance(m, dict) and m.get("role") == "bot"]
    return True, (bot_msgs[-1] if bot_msgs else ""), ""


def parse_verify_json(reply: str) -> dict | None:
    if not reply:
        return None
    dec = json.JSONDecoder()
    best = None
    idx = 0
    while idx < len(reply):
        start = reply.find("{", idx)
        if start < 0:
            break
        try:
            obj, end = dec.raw_decode(reply, start)
            if isinstance(obj, dict) and "gh_logged_in" in obj and "gh_user" in obj:
                best = obj
            idx = end
        except json.JSONDecodeError:
            idx = start + 1
    return best


def start_device_flow(slug: str, aid: str, gh_user: str) -> dict:
    start_msg = "\n".join([
        f"Security notice ({slug}): never transmit passwords or 2FA secrets. Run official GitHub CLI Device OAuth inside your workspace and reply ONLY with the one-time 8-character device code (`XXXX-YYYY`):",
        "```bash",
        'LOGF=$(mktemp /tmp/gh_dev.XXXXXX.log) && chmod 600 "$LOGF"',
        'nohup bash -c \'(sleep 2; printf "\\n"; sleep 2; printf "\\n"; sleep 240) | BROWSER=true GH_PROMPT_DISABLED=0 script -q -c "gh auth login --hostname github.com --git-protocol https --scopes repo --web" "$1"\' _ "$LOGF" >/dev/null 2>&1 &',
        'sleep 6 && cat "$LOGF"',
        "```",
        "Reply with the 8-char code only, ending with [STATUS:IDLE].",
    ])
    ok_send, reply, err = send_and_read(aid, start_msg, new_session=True, timeout_ms=80000)
    if not ok_send:
        return {"ok": False, "slug": slug, "github_user": gh_user, "stage": "send_failed", "error": err}
    codes = re.findall(r"\b[A-F0-9]{4}-[A-F0-9]{4}\b", reply)
    if not codes:
        return {"ok": False, "slug": slug, "github_user": gh_user, "stage": "get_code", "reply": reply[:260]}
    code = codes[-1]
    return {
        "ok": True,
        "slug": slug,
        "github_user": gh_user,
        "stage": "awaiting_operator_approval",
        "verification_uri": "https://github.com/login/device",
        "user_code": code,
        "next_step": f"Open https://github.com/login/device in an isolated browser profile signed into '{gh_user}', enter {code}, then run: python3 orchestrator/gh_device_bridge.py --slug {slug} --mode verify",
    }


def verify_device_login(slug: str, aid: str, gh_user: str) -> dict:
    expected = (gh_user or "").strip()
    verify_msg = (
        f"Verify `gh` login for `{expected}`: run `gh auth setup-git && gh api user --jq .login` (never print tokens), "
        'reply with one line JSON: {"gh_logged_in":true/false,"gh_user":"<login>"}, ending with [STATUS:IDLE].'
    )
    ok_send, vreply, err = send_and_read(aid, verify_msg, new_session=False, timeout_ms=60000)
    if not ok_send:
        return {"ok": False, "slug": slug, "github_user": expected, "stage": "send_failed", "error": err}
    parsed = parse_verify_json(vreply)
    actual_user = str((parsed or {}).get("gh_user") or "").strip()
    ok = bool(
        parsed is not None
        and parsed.get("gh_logged_in") is True
        and bool(expected)
        and actual_user.lower() == expected.lower()
    )
    return {
        "ok": ok,
        "slug": slug,
        "github_user": expected,
        "actual_github_user": actual_user or None,
        "stage": "verified" if ok else "verify_failed",
        "verifyReply": vreply[:240],
    }


def main():
    ap = argparse.ArgumentParser(description="Operator-assisted single-account GitHub CLI Device OAuth coordinator")
    ap.add_argument("--slug", required=True, help="Single fleet agent slug")
    ap.add_argument("--mode", choices=["start", "verify"], default="start")
    ap.add_argument("--fleet", default=str(common.default_fleet_file()))
    args = ap.parse_args()

    if "," in args.slug:
        print(json.dumps({"ok": False, "error": "batch_login_disabled", "detail": "Invoke with one --slug at a time."}))
        sys.exit(2)

    fleet = common.load_fleet_doc(common.resolve_project_path(args.fleet))
    info = next((a for a in fleet.get("agents", []) if a.get("slug") == args.slug or a.get("accountId") == args.slug), None)
    if not info:
        print(json.dumps({"ok": False, "slug": args.slug, "error": "not_in_fleet"}))
        sys.exit(1)

    gh_user = info.get("github_user") or ""
    aid = info.get("accountId") or args.slug
    res = start_device_flow(args.slug, aid, gh_user) if args.mode == "start" else verify_device_login(args.slug, aid, gh_user)
    print(json.dumps(res, ensure_ascii=False, indent=2))
    sys.exit(0 if res.get("ok") else 1)


if __name__ == "__main__":
    main()
