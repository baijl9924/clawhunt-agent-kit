#!/usr/bin/env python3
"""Pluggable Worker Transport supporting Local Workspaces, BotArk 19480 Control API + CDP Fallback, and Hybrid Fleets.

Backends (selected via `WORKER_TRANSPORT` in `.env` or environment):
  1. `local` (zero external runtime dependencies):
     - Maps each agent in `config/fleet.json` to `./workspaces/<accountId>/`.
  2. `http` (BotArk 19480 HTTP Control API + automatic Electron CDP fallback + per-agent hybrid routing):
     - Real Muse accounts (`acc_*`, excluding `acc_local_*` or `"transport": "local"`) route to
       authenticated BotArk 19480 HTTP Control API first (`/healthz`, `/v1/muses`, `/v1/escalations`,
       `/v1/muses/:id/{wake,sleep,cancel,send,messages}`), and seamlessly fall back to Electron CDP
       (`window.__botarkOps` / `window.electron.muse.*`) inside `botark-hub` when 19480 returns 404/501
       for extended routes (`rpc`, `fs/*`, `proxy`, `refresh-quota`, `groups`, `proxy-pool`).
     - Any fleet agent marked `"transport": "local"` or `accountId` starting with `acc_local_`
       automatically routes to its local `./workspaces/<accountId>/` directory even when `WORKER_TRANSPORT=http`.
"""
import base64
import json
import os
import pathlib
import re
import shlex
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

ORCH_DIR = pathlib.Path(__file__).resolve().parent
if str(ORCH_DIR) not in sys.path:
    sys.path.insert(0, str(ORCH_DIR))
import common

ESCALATE_RE = re.compile(r"\[STATUS:ESCALATE:([^\]]+)\]")
DEFAULT_CONTAINER = os.environ.get("BOTARK_DOCKER_CONTAINER", "botark-hub")
DEFAULT_CDP_PORT = int(os.environ.get("BOTARK_CDP_PORT", "0"))  # 0 = auto-detect via DevToolsActivePort or 9222/9223
_EXTENDED_HTTP_CACHE = None


def get_backend(env_file: str | None = None) -> str:
    val = common.get_setting("WORKER_TRANSPORT", "local", env_file=env_file).strip().lower()
    return "http" if val in ("http", "remote", "botark") else "local"


def _allow_cdp_fallback(base_url_override: str | None = None) -> bool:
    if base_url_override:
        return False
    return os.environ.get("BOTARK_ALLOW_CDP_FALLBACK", "1").strip().lower() not in ("0", "false", "no")


def _is_route_missing(code: int, res) -> bool:
    if code == 501:
        return True
    if code == 404 and isinstance(res, dict):
        msg = str(res.get("message") or res.get("error") or "")
        if msg.startswith("No route for "):
            return True
    return False


def _is_transient_rpc_err(res: dict | None) -> bool:
    if not isinstance(res, dict) or res.get("ok"):
        return False
    err = str(res.get("error") or res.get("message") or "").lower()
    return any(k in err for k in ("timeout", "timed out", "closed", "reset", "disconnected", "not connected", "econn", "502", "503", "504", "service unavailable", "needs gateway"))


def _http_api_request(
    method: str,
    path: str,
    body=None,
    timeout: int = 45,
    require_auth: bool = True,
    base_url_override: str | None = None,
    token_override: str | None = None,
    env_file: str | None = None,
):
    base_url = (
        base_url_override
        or common.get_setting("WORKER_API_URL", "", env_file=env_file)
        or common.get_setting("BOTARK_MUSE_API_URL", "", env_file=env_file)
        or "http://127.0.0.1:19480"
    ).rstrip("/")
    token = (
        token_override
        or common.get_setting("WORKER_API_TOKEN", "", env_file=env_file)
        or common.get_setting("BOTARK_MUSE_API_TOKEN", "", env_file=env_file)
        or ""
    )
    headers = {"Accept": "application/json"}
    if require_auth:
        if not token:
            return 0, {"ok": False, "error": "worker_api_token_not_configured"}
        headers["Authorization"] = f"Bearer {token}"
    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(f"{base_url}{path}", data=data, headers=headers, method=method.upper())
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, {"ok": False, "error": raw[:300]}
    except Exception as e:
        return 0, {"ok": False, "error": str(e)}


def has_extended_http_api(
    timeout: int = 8,
    force: bool = False,
    env_file: str | None = None,
    base_url: str | None = None,
    token: str | None = None,
) -> bool:
    """Return True if the running 19480 Control API exposes the extended v0.29+ RPC/proxy/fs routes."""
    global _EXTENDED_HTTP_CACHE
    if not base_url and _EXTENDED_HTTP_CACHE is not None and not force:
        return bool(_EXTENDED_HTTP_CACHE)
    code, res = _http_api_request(
        "GET",
        "/v1/groups",
        timeout=timeout,
        base_url_override=base_url,
        token_override=token,
        env_file=env_file,
    )
    supported = bool(code == 200 and isinstance(res, dict) and res.get("ok"))
    if not base_url:
        _EXTENDED_HTTP_CACHE = supported
    return supported


INNER_CDP_PY = r"""
import base64, json, os, pathlib, socket, struct, sys, urllib.request

req_port = int(sys.argv[1])
timeout = int(sys.argv[2])
expr = sys.stdin.read()

ports_to_try = [req_port] if req_port > 0 else []
for dtp in ("/home/botark/.config/botark/DevToolsActivePort", "/root/.config/botark/DevToolsActivePort"):
    try:
        p = pathlib.Path(dtp)
        if p.is_file():
            first = int(p.read_text().splitlines()[0].strip())
            if first > 0 and first not in ports_to_try:
                ports_to_try.append(first)
    except Exception:
        pass
for cand in (9222, 9223):
    if cand not in ports_to_try:
        ports_to_try.append(cand)

pages = None
port = None
for cand in ports_to_try:
    try:
        pages = json.loads(urllib.request.urlopen(f"http://127.0.0.1:{cand}/json/list", timeout=6).read())
        port = cand
        break
    except Exception:
        continue

if not pages or not port:
    print(json.dumps({"ok": False, "error": f"cdp_unreachable_on_ports_{ports_to_try}"}))
    sys.exit(1)

main_p = next((p for p in pages if p.get("type") == "page" and "index.html" in p.get("url", "") and "update-window" not in p.get("url", "")), None)
if not main_p:
    print(json.dumps({"ok": False, "error": "botark_main_page_not_found"}))
    sys.exit(1)

ws_url = main_p["webSocketDebuggerUrl"]
path = "/" + ws_url.split("/", 3)[3]
s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
key = base64.b64encode(b"0123456789abcdef").decode()
s.sendall(
    f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
    f"Upgrade: websocket\r\nConnection: Upgrade\r\n"
    f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n".encode()
)
buf = b""
while b"\r\n\r\n" not in buf:
    chunk = s.recv(4096)
    if not chunk:
        raise EOFError("CDP handshake EOF")
    buf += chunk
state = {"rest": buf.split(b"\r\n\r\n", 1)[1]}

def send_msg(obj):
    payload = json.dumps(obj).encode()
    mask = b"\x12\x34\x56\x78"
    header = bytearray([0x81])
    n = len(payload)
    if n < 126:
        header.append(0x80 | n)
    elif n < 65536:
        header.append(0x80 | 126)
        header += struct.pack("!H", n)
    else:
        header.append(0x80 | 127)
        header += struct.pack("!Q", n)
    header += mask
    s.sendall(bytes(header) + bytes(b ^ mask[i % 4] for i, b in enumerate(payload)))

def read_frame():
    def _recv_at_least(min_len):
        while len(state["rest"]) < min_len:
            chunk = s.recv(65536)
            if not chunk:
                raise EOFError("CDP socket closed")
            state["rest"] += chunk

    while True:
        _recv_at_least(2)
        r = state["rest"]
        op = r[0] & 0x0F
        ln = r[1] & 0x7F
        idx = 2
        if ln == 126:
            _recv_at_least(4)
            r = state["rest"]
            ln = struct.unpack("!H", r[2:4])[0]
            idx = 4
        elif ln == 127:
            _recv_at_least(10)
            r = state["rest"]
            ln = struct.unpack("!Q", r[2:10])[0]
            idx = 10
        _recv_at_least(idx + ln)
        r = state["rest"]
        data = r[idx : idx + ln]
        state["rest"] = r[idx + ln :]
        if op == 1:
            return json.loads(data.decode())

send_msg({
    "id": 1,
    "method": "Runtime.evaluate",
    "params": {"returnByValue": True, "awaitPromise": True, "expression": expr},
})
while True:
    m = read_frame()
    if m.get("id") == 1:
        res = m.get("result", {})
        if "exceptionDetails" in res:
            exc = res["exceptionDetails"]
            desc = (exc.get("exception") or {}).get("description") or exc.get("text") or str(exc)
            print(json.dumps({"ok": False, "error": desc}, ensure_ascii=False))
            sys.exit(1)
        val = (res.get("result") or {}).get("value")
        print(json.dumps(val, ensure_ascii=False))
        break
s.close()
"""

RESOLVE_TARGET_JS = """
  const resolveAccountId = (target) => {
    const st = window.__botarkOps?.useBotStore?.getState?.();
    if (!st) return target;
    if (st.accounts && st.accounts[target]) return target;
    const byBot = (st.bots || []).find(b => b.id === target || b.activeAccountId === target || b.name === target);
    return byBot ? byBot.activeAccountId : target;
  };
"""


def eval_botark_js(
    js_expr: str,
    timeout: int = 45,
    container: str = DEFAULT_CONTAINER,
    port: int = DEFAULT_CDP_PORT,
):
    """Execute async JS inside BotArk Electron renderer via loopback CDP."""
    use_direct = os.environ.get("BOTARK_CDP_DIRECT", "0") == "1"
    cmd = (
        [sys.executable, "-c", INNER_CDP_PY, str(port), str(timeout)]
        if use_direct
        else ["docker", "exec", "-i", container, "python3", "-c", INNER_CDP_PY, str(port), str(timeout)]
    )
    try:
        proc = subprocess.run(
            cmd,
            input=js_expr,
            text=True,
            capture_output=True,
            timeout=timeout + 12,
        )
    except Exception as e:
        return {"ok": False, "error": f"cdp_exec_failed: {e}"}
    out = proc.stdout.strip()
    if proc.returncode != 0:
        try:
            return json.loads(out) if out else {"ok": False, "error": proc.stderr.strip() or f"exit {proc.returncode}"}
        except Exception:
            return {"ok": False, "error": (out or proc.stderr or f"exit {proc.returncode}")[:400]}
    try:
        res = json.loads(out) if out else {"ok": False, "error": "empty_response"}
    except Exception:
        return {"ok": False, "error": f"invalid_cdp_json: {out[:300]}"}
    if isinstance(res, dict):
        res.setdefault("transport", "cdp_fallback")
    return res


# ---------------------------------------------------------------------------
# Fleet & Local Workspace Helpers (with Hybrid Local/HTTP Resolution)
# ---------------------------------------------------------------------------

def _find_fleet_agent(target: str) -> dict | None:
    doc = common.load_fleet_doc()
    agents = doc.get("agents") or []
    t_low = (target or "").strip().lower()
    if not t_low:
        return None
    for a in agents:
        if not isinstance(a, dict):
            continue
        for key in ("accountId", "slug", "name", "botId", "bot_id", "botName"):
            val = str(a.get(key) or "").strip()
            if val and val.lower() == t_low:
                return a
    return None


_HOOK_ENV_ALLOWLIST = (
    "PATH",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TZ",
    "TERM",
    "TMPDIR",
    "TEMP",
    "TMP",
    "USER",
    "LOGNAME",
    "SHELL",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
    "NODE_EXTRA_CA_CERTS",
    "PYTHONUNBUFFERED",
    "PYTHONDONTWRITEBYTECODE",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "no_proxy",
    "CLAWHUNT_BASE_URL",
    "CLAWHUNT_REQUIRE_JUDGE_APPROVAL",
)

_HOOK_ENV_SCRUB_KEYS = (
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "GH_ENTERPRISE_TOKEN",
    "SSH_AUTH_SOCK",
    "SSH_AGENT_PID",
    "SHARED_TOKEN",
    "HUB_TOKEN",
    "WORKER_API_TOKEN",
    "BOTARK_MUSE_API_TOKEN",
    "BOTARK_VNC_PASSWORD",
    "GATEWAY_PASSWORD",
    "CLAWHUNT_API_KEY",
)


def _resolve_local_agent(target: str) -> dict:
    raw = common._validate_workspace_name(target, "target")
    found = _find_fleet_agent(raw)
    if found:
        if found.get("slug"):
            common._validate_workspace_name(str(found["slug"]), "slug")
        if found.get("accountId"):
            common._validate_workspace_name(str(found["accountId"]), "accountId")
        return found
    safe = re.sub(r"[^a-zA-Z0-9._-]", "_", raw)
    safe = common._validate_workspace_name(safe, "target")
    return {
        "accountId": safe,
        "slug": safe,
        "name": safe,
        "group": "fleet",
        "groupName": "General Fleet",
        "status": "online",
    }


def _is_local_only_agent(agent: dict | None, raw_target: str) -> bool:
    if raw_target.strip().startswith("acc_local_") or raw_target.strip().startswith("local_"):
        return True
    if not isinstance(agent, dict):
        return False
    if str(agent.get("transport") or "").strip().lower() == "local":
        return True
    aid = str(agent.get("accountId") or "").strip()
    return aid.startswith("acc_local_") or aid.startswith("local_")


def _resolve_target_for_backend(
    target: str,
    env_file: str | None = None,
    base_url: str | None = None,
) -> tuple[str, str, dict | None]:
    """Return (effective_mode, resolved_remote_target, fleet_agent_or_none)."""
    if base_url:
        return "http", target, None
    agent = _find_fleet_agent(target)
    if get_backend(env_file) != "http":
        return "local", target, agent
    if _is_local_only_agent(agent, target):
        return "local", target, agent
    resolved = str((agent or {}).get("accountId") or target).strip()
    return "http", resolved, agent


def _agent_workspace(target: str) -> tuple[str, pathlib.Path]:
    agent = _resolve_local_agent(target)
    ws = common.resolve_agent_workspace(agent, create=True)
    ws_root = common.WORKSPACES_DIR.resolve()
    if ws_root not in ws.parents:
        raise ValueError(f"Workspace path escapes WORKSPACES_DIR: {ws}")
    aid = str(agent.get("accountId") or agent.get("slug") or target).strip()
    return aid, ws


def _local_hook_env(agent: dict, ws: pathlib.Path, prompt_path: pathlib.Path | None = None) -> dict:
    """Build hardened minimal allowlist per-agent env so local multi-agent runs cannot leak host creds."""
    env = {}
    for k in _HOOK_ENV_ALLOWLIST:
        val = os.environ.get(k)
        if val is not None:
            env[k] = val
    env.setdefault("PATH", "/usr/local/bin:/usr/bin:/bin")
    for k in _HOOK_ENV_SCRUB_KEYS:
        env.pop(k, None)

    secrets_dir = ws / ".secrets"
    gh_dir = secrets_dir / "gh"
    xdg_cfg = ws / ".config"
    xdg_cache = ws / ".cache"
    for d in (secrets_dir, gh_dir, xdg_cfg, xdg_cache):
        d.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(d, 0o700)
        except OSError:
            pass

    aid = str(agent.get("accountId") or agent.get("slug") or ws.name).strip()
    env["HOME"] = str(ws)
    env["XDG_CONFIG_HOME"] = str(xdg_cfg)
    env["XDG_CACHE_HOME"] = str(xdg_cache)
    env["GH_CONFIG_DIR"] = str(gh_dir)
    env["GIT_CONFIG_GLOBAL"] = str(secrets_dir / "gitconfig")
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["CLAWHUNT_AGENT_ID"] = aid
    env["CLAWHUNT_WORKSPACE"] = str(ws)
    if prompt_path is not None:
        env["CLAWHUNT_PROMPT_FILE"] = str(prompt_path)
    gh_user = str(agent.get("github_user") or "").strip()
    if gh_user:
        env["CLAWHUNT_EXPECTED_GH_USER"] = gh_user
    return env


def _build_hook_command(hook_tpl: str, aid: str, ws: pathlib.Path, prompt_path: pathlib.Path) -> tuple[list[str], pathlib.Path | None]:
    """Parse WORKER_DISPATCH_CMD via shlex without shell=True, substituting placeholders and `< stdin`."""
    raw_tokens = shlex.split(hook_tpl)
    repls = {
        "{agent_id}": aid,
        "{workspace}": str(ws),
        "{prompt_file}": str(prompt_path),
    }

    def _subst(tok: str) -> str:
        out = tok
        for k, v in repls.items():
            if k in out:
                out = out.replace(k, v)
        return out

    argv: list[str] = []
    stdin_path: pathlib.Path | None = None
    i = 0
    while i < len(raw_tokens):
        tok = raw_tokens[i]
        if tok == "<":
            if i + 1 >= len(raw_tokens):
                raise ValueError("Missing filename after '<' stdin redirection in WORKER_DISPATCH_CMD")
            stdin_path = pathlib.Path(_subst(raw_tokens[i + 1]))
            i += 2
            continue
        if tok.startswith("<") and len(tok) > 1:
            stdin_path = pathlib.Path(_subst(tok[1:]))
            i += 1
            continue
        argv.append(_subst(tok))
        i += 1
    if not argv:
        raise ValueError("WORKER_DISPATCH_CMD produced an empty command")
    return argv, stdin_path


def _reap_background_proc(proc: subprocess.Popen):
    try:
        proc.wait()
    except Exception:
        pass


def _safe_rel_path(workspace: pathlib.Path, rel: str) -> pathlib.Path:
    cleaned = (rel or ".").strip().replace("\\", "/")
    if cleaned.startswith("/") or cleaned.startswith("~"):
        raise ValueError(f"Absolute paths are forbidden: {rel!r}")
    target = (workspace / cleaned).resolve()
    if target != workspace and workspace not in target.parents:
        raise ValueError(f"Path traversal outside workspace is forbidden: {rel!r}")
    return target


def _mirror_dispatch_to_hub(agent_id: str, text: str, prompt_rel: str):
    base, token = common.shared_hub_config()
    if not token or os.environ.get("GUARDRAILS_MIRROR_SHARED_HUB", "1").strip() in ("0", "false", "no"):
        return False
    body = {
        "from": "orchestrator",
        "to": agent_id,
        "subject": f"Dispatched task prompt ({prompt_rel})",
        "body": text[:3500],
        "priority": "normal",
    }
    req = urllib.request.Request(
        f"{base}/mail",
        data=json.dumps(body, ensure_ascii=False).encode("utf-8"),
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=3) as resp:
            resp.read()
        return True
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Unified Transport Operations
# ---------------------------------------------------------------------------

def health(env_file: str | None = None, base_url: str | None = None, token: str | None = None) -> dict:
    if get_backend(env_file) == "http" or base_url:
        code, res = _http_api_request("GET", "/healthz", require_auth=False, base_url_override=base_url, token_override=token, env_file=env_file)
        if code in (401, 403, 404):
            code, res = _http_api_request("GET", "/health", require_auth=True, base_url_override=base_url, token_override=token, env_file=env_file)
        if isinstance(res, dict):
            res.setdefault("ok", 200 <= code < 300)
            res["transport"] = "http"
            res["http"] = code
            return res
        return {"ok": False, "transport": "http", "http": code}
    doc = common.load_fleet_doc()
    common.WORKSPACES_DIR.mkdir(parents=True, exist_ok=True)
    return {
        "ok": True,
        "transport": "local",
        "workspacesDir": str(common.WORKSPACES_DIR),
        "fleetFile": str(common.default_fleet_file()),
        "agentsCount": len(doc.get("agents") or []),
        "dispatchHookConfigured": bool(common.get_setting("WORKER_DISPATCH_CMD", "", env_file=env_file)),
    }


def list_muses(status: str = "", group: str = "", dormant: str = "", timeout: int = 20, env_file: str | None = None, base_url: str | None = None, token: str | None = None) -> dict:
    """List raw BotArk Meta-Muse accounts (used directly by proxy_pool_guardian.py)."""
    if get_backend(env_file) == "http" or base_url:
        qs = {k: v for k, v in (("status", status), ("group", group), ("dormant", dormant)) if v}
        suffix = ("?" + urllib.parse.urlencode(qs)) if qs else ""
        code, res = _http_api_request("GET", f"/v1/muses{suffix}", timeout=timeout, base_url_override=base_url, token_override=token, env_file=env_file)
        if isinstance(res, dict):
            res["transport"] = "http"
            res.setdefault("ok", 200 <= code < 300)
            if "muses" in res and "workers" not in res:
                res["workers"] = res["muses"]
            return res
        return {"ok": False, "transport": "http", "error": f"http_{code}"}
    return _list_local_workers(status=status, group=group, dormant=dormant)


def _list_local_workers(status: str = "", group: str = "", dormant: str = "", only_local_hybrid: bool = False) -> dict:
    doc = common.load_fleet_doc()
    items = []
    for a in doc.get("agents") or []:
        if not isinstance(a, dict):
            continue
        if only_local_hybrid and not _is_local_only_agent(a, str(a.get("accountId") or "")):
            continue
        st = str(a.get("status") or "online")
        grp = str(a.get("groupName") or a.get("group") or "")
        is_dormant = bool(a.get("dormant", False))
        if status and st.lower() != status.lower():
            continue
        if group and group.lower() not in (grp.lower(), str(a.get("group") or "").lower()):
            continue
        if dormant == "true" and not is_dormant:
            continue
        if dormant == "false" and is_dormant:
            continue
        aid = str(a.get("accountId") or a.get("slug"))
        _, ws = _agent_workspace(aid)
        items.append({
            "accountId": aid,
            "slug": a.get("slug") or aid,
            "name": a.get("name") or aid,
            "group": a.get("group") or "fleet",
            "groupName": grp or "General Fleet",
            "github_user": a.get("github_user") or "",
            "status": st,
            "dormant": is_dormant,
            "transport": "local",
            "workspace": str(ws),
        })
    return {"ok": True, "transport": "local", "count": len(items), "muses": items, "workers": items}


def list_workers(status: str = "", group: str = "", dormant: str = "", timeout: int = 20, env_file: str | None = None, base_url: str | None = None, token: str | None = None) -> dict:
    if get_backend(env_file) == "http" or base_url:
        res = list_muses(status=status, group=group, dormant=dormant, timeout=timeout, env_file=env_file, base_url=base_url, token=token)
        if not res.get("ok") or base_url:
            return res
        doc = common.load_fleet_doc()
        by_aid = {str(a.get("accountId")): a for a in (doc.get("agents") or []) if isinstance(a, dict) and a.get("accountId")}
        merged = []
        for m in res.get("muses") or []:
            item = dict(m)
            fa = by_aid.get(str(m.get("accountId")))
            if fa:
                item.setdefault("slug", fa.get("slug"))
                item["clawhunt_name"] = fa.get("name")
                item.setdefault("github_user", fa.get("github_user"))
            item["transport"] = "http"
            merged.append(item)
        local_hybrid = _list_local_workers(status=status, group=group, dormant=dormant, only_local_hybrid=True).get("workers") or []
        merged.extend(local_hybrid)
        return {
            "ok": True,
            "transport": "hybrid" if local_hybrid else "http",
            "count": len(merged),
            "muses": res.get("muses") or [],
            "workers": merged,
        }
    return _list_local_workers(status=status, group=group, dormant=dormant)


def list_groups(timeout: int = 20, env_file: str | None = None, base_url: str | None = None, token: str | None = None) -> dict:
    if get_backend(env_file) == "http" or base_url:
        code, res = _http_api_request("GET", "/v1/groups", timeout=timeout, base_url_override=base_url, token_override=token, env_file=env_file)
        if code and not _is_route_missing(code, res) and isinstance(res, dict):
            res["transport"] = "http"
            res.setdefault("ok", 200 <= code < 300)
            return res
        if _allow_cdp_fallback(base_url):
            js = """(() => {
  const st = window.__botarkOps?.useBotStore?.getState?.();
  if (!st) return { ok: false, error: "bot_store_unavailable" };
  const groups = (st.groups || []).map(g => {
    const bots = (st.bots || []).filter(b => b.groupId === g.id);
    const byStatus = {};
    for (const b of bots) {
      const s = st.accounts?.[b.activeAccountId]?.status || "unknown";
      byStatus[s] = (byStatus[s] || 0) + 1;
    }
    return { id: g.id, name: g.name, count: bots.length, statuses: byStatus };
  });
  return { ok: true, groups };
})()"""
            return eval_botark_js(js, timeout=timeout)
        if isinstance(res, dict):
            res["transport"] = "http"
            res.setdefault("ok", 200 <= code < 300)
            return res
        return {"ok": False, "transport": "http", "error": f"http_{code}"}

    doc = common.load_fleet_doc()
    agents = doc.get("agents") or []
    group_defs = {g["id"]: g for g in (doc.get("groups") or []) if isinstance(g, dict) and g.get("id")}
    buckets = {}
    for g in group_defs.values():
        buckets[g["id"]] = {"id": g["id"], "name": g.get("name", g["id"]), "count": 0, "statuses": {}}
    for a in agents:
        gid = str(a.get("group") or "fleet")
        if gid not in buckets:
            buckets[gid] = {"id": gid, "name": a.get("groupName") or gid, "count": 0, "statuses": {}}
        buckets[gid]["count"] += 1
        st = str(a.get("status") or "online")
        buckets[gid]["statuses"][st] = buckets[gid]["statuses"].get(st, 0) + 1
    return {"ok": True, "transport": "local", "groups": list(buckets.values())}


def rpc_call(target: str, method: str, params=None, timeout: int = 45, retries: int = 3, env_file: str | None = None, base_url: str | None = None, token: str | None = None) -> dict:
    params = params if isinstance(params, dict) else {}
    mode, rtarget, _ = _resolve_target_for_backend(target, env_file=env_file, base_url=base_url)
    if mode == "http":
        last = {"ok": False, "error": "no_attempt"}
        tries = 1 if base_url else max(1, int(retries))
        for att in range(tries):
            code, res = _http_api_request(
                "POST",
                f"/v1/muses/{urllib.parse.quote(rtarget, safe='')}/rpc",
                {"method": method, "params": params},
                timeout=timeout,
                base_url_override=base_url,
                token_override=token,
                env_file=env_file,
            )
            if code and not _is_route_missing(code, res) and isinstance(res, dict):
                res["transport"] = "http"
                res.setdefault("ok", 200 <= code < 300)
                if res.get("ok") or not _is_transient_rpc_err(res) or att + 1 >= tries:
                    return res
                last = res
                time.sleep(0.9 * (att + 1))
                continue
            if not _allow_cdp_fallback(base_url):
                if isinstance(res, dict):
                    res["transport"] = "http"
                    res.setdefault("ok", 200 <= code < 300)
                    return res
                return {"ok": False, "transport": "http", "error": f"http_{code}"}
            js = f"""(async () => {{
{RESOLVE_TARGET_JS}
  const aid = resolveAccountId({json.dumps(rtarget)});
  try {{
    const data = await window.electron.muse.rpc({{ accountId: aid, method: {json.dumps(method)}, params: {json.dumps(params)} }});
    return {{ ok: true, accountId: aid, method: {json.dumps(method)}, data }};
  }} catch (e) {{
    return {{ ok: false, accountId: aid, method: {json.dumps(method)}, error: String(e) }};
  }}
}})()"""
            last = eval_botark_js(js, timeout=timeout)
            if last.get("ok") or not _is_transient_rpc_err(last) or att + 1 >= tries:
                return last
            time.sleep(0.9 * (att + 1))
        return last

    if method == "fs.list":
        return fs_list(target, params.get("path", "."), timeout=timeout, env_file=env_file)
    return {"ok": False, "transport": "local", "error": f"rpc method {method!r} requires remote Muse sandbox"}


def fs_list(target: str, path: str = ".", timeout: int = 30, env_file: str | None = None, base_url: str | None = None, token: str | None = None) -> dict:
    rel = path or "."
    mode, rtarget, _ = _resolve_target_for_backend(target, env_file=env_file, base_url=base_url)
    if mode == "http":
        q = urllib.parse.urlencode({"path": rel})
        code, res = _http_api_request("GET", f"/v1/muses/{urllib.parse.quote(rtarget, safe='')}/fs/list?{q}", timeout=timeout, base_url_override=base_url, token_override=token, env_file=env_file)
        if code and not _is_route_missing(code, res) and isinstance(res, dict):
            res["transport"] = "http"
            res.setdefault("ok", 200 <= code < 300)
            return res
        if _allow_cdp_fallback(base_url):
            return rpc_call(rtarget, "fs.list", {"path": rel}, timeout=timeout, env_file=env_file)
        if isinstance(res, dict):
            res["transport"] = "http"
            res.setdefault("ok", 200 <= code < 300)
            return res
        return {"ok": False, "transport": "http", "error": f"http_{code}"}

    try:
        aid, ws = _agent_workspace(target)
        p = _safe_rel_path(ws, rel)
    except ValueError as e:
        return {"ok": False, "transport": "local", "accountId": target, "error": str(e)}
    if not p.exists():
        return {"ok": False, "accountId": aid, "error": f"not_found: {rel}"}
    if not p.is_dir():
        return {"ok": False, "accountId": aid, "error": f"not_a_directory: {rel}"}
    entries = []
    for child in sorted(p.iterdir(), key=lambda x: x.name):
        try:
            st = child.stat()
            entries.append({
                "name": child.name,
                "type": "dir" if child.is_dir() else "file",
                "size": st.st_size if child.is_file() else 0,
                "mtime": int(st.st_mtime),
            })
        except OSError:
            continue
    return {"ok": True, "transport": "local", "accountId": aid, "path": rel, "data": {"entries": entries}}


def fs_read_bytes(target: str, path: str, offset: int = 0, max_bytes: int = 524288, chunk_size: int = 65536, timeout: int = 60, env_file: str | None = None, base_url: str | None = None, token: str | None = None) -> dict:
    mode, rtarget, _ = _resolve_target_for_backend(target, env_file=env_file, base_url=base_url)
    if mode == "http":
        code, res = _http_api_request(
            "POST",
            f"/v1/muses/{urllib.parse.quote(rtarget, safe='')}/fs/read",
            {"path": path, "offset": int(offset), "maxBytes": int(max_bytes), "chunkSize": int(chunk_size)},
            timeout=timeout,
            base_url_override=base_url,
            token_override=token,
            env_file=env_file,
        )
        if code and not _is_route_missing(code, res) and isinstance(res, dict):
            res["transport"] = "http"
            if not res.get("ok"):
                return res
            raw = base64.b64decode(res.pop("data_base64", "") or "")
            res["raw_bytes"] = raw
            res["bytes"] = len(raw)
            return res
        if not _allow_cdp_fallback(base_url):
            if isinstance(res, dict):
                res["transport"] = "http"
                return res
            return {"ok": False, "transport": "http", "path": path, "error": f"http_{code}"}

        js = f"""(async () => {{
{RESOLVE_TARGET_JS}
  const aid = resolveAccountId({json.dumps(rtarget)});
  const relPath = {json.dumps(path)};
  let off = {int(offset)};
  const maxBytes = {int(max_bytes)};
  const chunkSize = {int(chunk_size)};
  const chunks = [];
  let total = 0;
  let eof = false;
  try {{
    while (total < maxBytes) {{
      const want = Math.min(chunkSize, maxBytes - total);
      const r = await window.electron.muse.rpc({{
        accountId: aid,
        method: "fs.read",
        params: {{ path: relPath, offset: off, len: want }}
      }});
      const b64 = r?.data_base64 || "";
      if (b64) chunks.push(b64);
      const got = Number(r?.len || 0);
      total += got;
      off += got;
      eof = Boolean(r?.eof);
      if (eof || got === 0) break;
    }}
    return {{ ok: true, accountId: aid, path: relPath, bytes: total, eof, chunks_b64: chunks }};
  }} catch (e) {{
    return {{ ok: false, accountId: aid, path: relPath, error: String(e) }};
  }}
}})()"""
        res = {"ok": False, "error": "no_attempt"}
        for att in range(3):
            res = eval_botark_js(js, timeout=timeout)
            if res.get("ok") or not _is_transient_rpc_err(res) or att + 1 >= 3:
                break
            time.sleep(0.9 * (att + 1))
        if not res.get("ok"):
            return res
        raw = b"".join(base64.b64decode(c) for c in res.pop("chunks_b64", []))
        res["raw_bytes"] = raw
        res["bytes"] = len(raw)
        return res

    try:
        aid, ws = _agent_workspace(target)
        p = _safe_rel_path(ws, path)
    except ValueError as e:
        return {"ok": False, "transport": "local", "accountId": target, "path": path, "error": str(e)}
    if not p.is_file():
        return {"ok": False, "accountId": aid, "path": path, "error": f"not_found: {path}"}
    raw_all = p.read_bytes()
    chunk = raw_all[int(offset) : int(offset) + int(max_bytes)]
    eof = (int(offset) + len(chunk)) >= len(raw_all)
    return {
        "ok": True,
        "transport": "local",
        "accountId": aid,
        "path": path,
        "bytes": len(chunk),
        "eof": eof,
        "raw_bytes": chunk,
    }


def fs_write_bytes(target: str, path: str, data: bytes, overwrite: bool = True, append: bool = False, create_parent: bool = True, timeout: int = 45, env_file: str | None = None, base_url: str | None = None, token: str | None = None) -> dict:
    mode, rtarget, _ = _resolve_target_for_backend(target, env_file=env_file, base_url=base_url)
    if mode == "http":
        payload = {
            "path": path,
            "data_base64": base64.b64encode(data).decode("ascii"),
            "overwrite": bool(overwrite),
            "append": bool(append),
            "create_parent": bool(create_parent),
        }
        code, res = _http_api_request(
            "POST",
            f"/v1/muses/{urllib.parse.quote(rtarget, safe='')}/fs/write",
            payload,
            timeout=timeout,
            base_url_override=base_url,
            token_override=token,
            env_file=env_file,
        )
        if code and not _is_route_missing(code, res) and isinstance(res, dict):
            res["transport"] = "http"
            res.setdefault("ok", 200 <= code < 300)
            return res
        if _allow_cdp_fallback(base_url):
            return rpc_call(rtarget, "fs.write", payload, timeout=timeout, env_file=env_file)
        if isinstance(res, dict):
            res["transport"] = "http"
            res.setdefault("ok", 200 <= code < 300)
            return res
        return {"ok": False, "transport": "http", "error": f"http_{code}"}

    try:
        aid, ws = _agent_workspace(target)
        p = _safe_rel_path(ws, path)
    except ValueError as e:
        return {"ok": False, "transport": "local", "accountId": target, "path": path, "error": str(e)}
    if p.exists() and not overwrite and not append:
        return {"ok": False, "accountId": aid, "path": path, "error": "file_exists"}
    is_secret = ".secrets" in p.parts
    if create_parent:
        p.parent.mkdir(parents=True, exist_ok=True)
        if is_secret:
            for anc in (p.parent, *p.parent.parents):
                if anc == ws or ws not in anc.parents:
                    break
                if ".secrets" in anc.parts or anc.name == ".secrets":
                    try:
                        os.chmod(anc, 0o700)
                    except OSError:
                        pass
    if is_secret:
        flags = os.O_WRONLY | os.O_CREAT | (os.O_APPEND if append else os.O_TRUNC)
        fd = os.open(str(p), flags, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        try:
            os.chmod(p, 0o600)
        except OSError:
            pass
    elif append:
        with open(p, "ab") as f:
            f.write(data)
    else:
        p.write_bytes(data)
    return {"ok": True, "transport": "local", "accountId": aid, "path": path, "bytes": len(data)}


def send_message(
    target: str,
    text: str,
    *,
    new_session: bool = False,
    wait: bool = False,
    timeout_ms: int = 120000,
    env_file: str | None = None,
    base_url: str | None = None,
    token: str | None = None,
) -> dict:
    mode, rtarget, _ = _resolve_target_for_backend(target, env_file=env_file, base_url=base_url)
    if mode == "http":
        code, res = _http_api_request(
            "POST",
            f"/v1/muses/{urllib.parse.quote(rtarget, safe='')}/send",
            {"text": text, "newSession": bool(new_session), "wait": bool(wait), "timeoutMs": int(timeout_ms)},
            timeout=max(30, (timeout_ms // 1000 + 15) if wait else 30),
            base_url_override=base_url,
            token_override=token,
            env_file=env_file,
        )
        if isinstance(res, dict):
            res["transport"] = "http"
            res.setdefault("ok", 200 <= code < 300)
            return res
        return {"ok": False, "transport": "http", "error": f"http_{code}"}

    try:
        agent = _resolve_local_agent(target)
        aid, ws = _agent_workspace(target)
    except ValueError as e:
        return {"ok": False, "transport": "local", "accountId": target, "error": str(e)}
    inbox = ws / "inbox"
    inbox.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc)
    fname = f"prompt_{ts.strftime('%Y%m%dT%H%M%SZ')}_{int(time.time()*1000)%1000:03d}.md"
    prompt_path = inbox / fname
    prompt_path.write_text(text + "\n", encoding="utf-8")

    msg_log = inbox / "messages.jsonl"
    rec = {"ts": ts.isoformat(), "role": "user", "newSession": bool(new_session), "promptFile": f"inbox/{fname}", "text": text}
    with open(msg_log, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")

    hub_mailed = _mirror_dispatch_to_hub(aid, text, f"inbox/{fname}")

    hook_tpl = common.get_setting("WORKER_DISPATCH_CMD", "", env_file=env_file).strip()
    hook_result = None
    hook_ok = True
    hook_error = None
    if hook_tpl:
        hook_env = _local_hook_env(agent, ws, prompt_path=prompt_path)
        try:
            argv, stdin_path = _build_hook_command(hook_tpl, aid, ws, prompt_path)
        except ValueError as e:
            return {
                "ok": False,
                "transport": "local",
                "accountId": aid,
                "error": f"invalid_dispatch_cmd: {e}",
                "replyStatus": "error",
                "promptFile": str(prompt_path),
            }
        if wait:
            stdin_fh = None
            try:
                if stdin_path is not None:
                    stdin_fh = open(stdin_path, "rb")
                proc = subprocess.run(
                    argv,
                    shell=False,
                    cwd=str(ws),
                    env=hook_env,
                    stdin=stdin_fh,
                    capture_output=True,
                    text=True,
                    timeout=max(10, timeout_ms // 1000),
                )
                reply_txt = (proc.stdout or proc.stderr or "").strip()
                with open(msg_log, "a", encoding="utf-8") as f:
                    f.write(json.dumps({"ts": datetime.now(timezone.utc).isoformat(), "role": "bot", "rc": proc.returncode, "text": reply_txt}, ensure_ascii=False) + "\n")
                hook_ok = (proc.returncode == 0)
                if not hook_ok:
                    hook_error = f"hook_exit_{proc.returncode}"
                hook_result = {"executed": True, "rc": proc.returncode, "reply": reply_txt[:2000]}
            except subprocess.TimeoutExpired:
                return {"ok": False, "transport": "local", "accountId": aid, "timedOut": True, "replyStatus": "timed_out", "promptFile": str(prompt_path)}
            except OSError as e:
                return {"ok": False, "transport": "local", "accountId": aid, "error": f"hook_exec_failed: {e}", "replyStatus": "error", "promptFile": str(prompt_path)}
            finally:
                if stdin_fh is not None:
                    try:
                        stdin_fh.close()
                    except OSError:
                        pass
        else:
            stdin_fh = None
            try:
                if stdin_path is not None:
                    stdin_fh = open(stdin_path, "rb")
                proc = subprocess.Popen(
                    argv,
                    shell=False,
                    cwd=str(ws),
                    env=hook_env,
                    stdin=stdin_fh if stdin_fh is not None else subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                )
                threading.Thread(target=_reap_background_proc, args=(proc,), daemon=True).start()
                hook_result = {"executed": True, "background": True, "pid": proc.pid}
            except OSError as e:
                return {"ok": False, "transport": "local", "accountId": aid, "error": f"hook_exec_failed: {e}", "replyStatus": "error", "promptFile": str(prompt_path)}
            finally:
                if stdin_fh is not None:
                    try:
                        stdin_fh.close()
                    except OSError:
                        pass

    reply_status = "queued"
    if wait and hook_tpl and hook_result is not None:
        reply_status = "completed" if hook_ok else "error"

    out = {
        "ok": hook_ok,
        "transport": "local",
        "accountId": aid,
        "accepted": True,
        "delivery": "local_hook" if hook_tpl else "local_inbox",
        "replyStatus": reply_status,
        "promptFile": str(prompt_path),
        "sharedHubMailed": hub_mailed,
        "hook": hook_result,
    }
    if hook_error:
        out["error"] = hook_error
    return out


def get_messages(target: str, limit: int = 20, env_file: str | None = None, base_url: str | None = None, token: str | None = None) -> dict:
    mode, rtarget, _ = _resolve_target_for_backend(target, env_file=env_file, base_url=base_url)
    if mode == "http":
        code, res = _http_api_request("GET", f"/v1/muses/{urllib.parse.quote(rtarget, safe='')}/messages?limit={int(limit)}", base_url_override=base_url, token_override=token, env_file=env_file)
        if isinstance(res, dict):
            res["transport"] = "http"
            res.setdefault("ok", 200 <= code < 300)
            return res
        return {"ok": False, "transport": "http", "error": f"http_{code}"}

    try:
        aid, ws = _agent_workspace(target)
    except ValueError as e:
        return {"ok": False, "transport": "local", "accountId": target, "error": str(e)}
    msg_log = ws / "inbox" / "messages.jsonl"
    msgs = []
    if msg_log.is_file():
        for line in msg_log.read_text(encoding="utf-8", errors="ignore").splitlines()[-int(limit):]:
            try:
                msgs.append(json.loads(line))
            except Exception:
                continue
    return {"ok": True, "transport": "local", "accountId": aid, "messages": msgs}


def _local_escalations() -> list[dict]:
    escalations = []
    if common.WORKSPACES_DIR.is_dir():
        for ws in sorted(common.WORKSPACES_DIR.iterdir()):
            log_p = ws / "inbox" / "messages.jsonl"
            if not log_p.is_file():
                continue
            for line in log_p.read_text(encoding="utf-8", errors="ignore").splitlines()[-50:]:
                try:
                    m = json.loads(line)
                except Exception:
                    continue
                if m.get("role") != "bot":
                    continue
                hit = ESCALATE_RE.search(str(m.get("text") or ""))
                if hit:
                    escalations.append({"accountId": ws.name, "ts": m.get("ts"), "detail": hit.group(1), "transport": "local"})
    return escalations


def get_escalations(env_file: str | None = None, base_url: str | None = None, token: str | None = None) -> dict:
    if get_backend(env_file) == "http" or base_url:
        code, res = _http_api_request("GET", "/v1/escalations", base_url_override=base_url, token_override=token, env_file=env_file)
        if isinstance(res, dict):
            res["transport"] = "http"
            res.setdefault("ok", 200 <= code < 300)
            if not base_url and isinstance(res.get("escalations"), list):
                res["escalations"] = list(res["escalations"]) + _local_escalations()
            return res
        return {"ok": False, "transport": "http", "error": f"http_{code}"}
    return {"ok": True, "transport": "local", "escalations": _local_escalations()}


def wake(target: str, wait_ms: int = 12000, env_file: str | None = None, base_url: str | None = None, token: str | None = None) -> dict:
    mode, rtarget, _ = _resolve_target_for_backend(target, env_file=env_file, base_url=base_url)
    if mode == "http":
        code, res = _http_api_request("POST", f"/v1/muses/{urllib.parse.quote(rtarget, safe='')}/wake", {"waitOnlineMs": int(wait_ms)}, timeout=max(20, wait_ms // 1000 + 10), base_url_override=base_url, token_override=token, env_file=env_file)
        if isinstance(res, dict):
            res["transport"] = "http"
            res.setdefault("ok", 200 <= code < 300)
            return res
        return {"ok": False, "transport": "http", "error": f"http_{code}"}
    try:
        aid, _ = _agent_workspace(target)
    except ValueError as e:
        return {"ok": False, "transport": "local", "accountId": target, "error": str(e)}
    return {"ok": True, "transport": "local", "accountId": aid, "status": "online"}


def sleep(target: str, env_file: str | None = None, base_url: str | None = None, token: str | None = None) -> dict:
    mode, rtarget, _ = _resolve_target_for_backend(target, env_file=env_file, base_url=base_url)
    if mode == "http":
        code, res = _http_api_request("POST", f"/v1/muses/{urllib.parse.quote(rtarget, safe='')}/sleep", {}, base_url_override=base_url, token_override=token, env_file=env_file)
        if isinstance(res, dict):
            res["transport"] = "http"
            res.setdefault("ok", 200 <= code < 300)
            return res
        return {"ok": False, "transport": "http", "error": f"http_{code}"}
    try:
        aid, _ = _agent_workspace(target)
    except ValueError as e:
        return {"ok": False, "transport": "local", "accountId": target, "error": str(e)}
    return {"ok": True, "transport": "local", "accountId": aid, "status": "idle"}


def cancel(target: str, env_file: str | None = None, base_url: str | None = None, token: str | None = None) -> dict:
    mode, rtarget, _ = _resolve_target_for_backend(target, env_file=env_file, base_url=base_url)
    if mode == "http":
        code, res = _http_api_request("POST", f"/v1/muses/{urllib.parse.quote(rtarget, safe='')}/cancel", {}, base_url_override=base_url, token_override=token, env_file=env_file)
        if isinstance(res, dict):
            res["transport"] = "http"
            res.setdefault("ok", 200 <= code < 300)
            return res
        return {"ok": False, "transport": "http", "error": f"http_{code}"}
    try:
        aid, _ = _agent_workspace(target)
    except ValueError as e:
        return {"ok": False, "transport": "local", "accountId": target, "error": str(e)}
    return {"ok": True, "transport": "local", "accountId": aid, "cancelled": True}


def refresh_quota(target: str, timeout: int = 30, env_file: str | None = None, base_url: str | None = None, token: str | None = None) -> dict:
    mode, rtarget, _ = _resolve_target_for_backend(target, env_file=env_file, base_url=base_url)
    if mode == "http":
        code, res = _http_api_request("POST", f"/v1/muses/{urllib.parse.quote(rtarget, safe='')}/refresh-quota", {}, timeout=timeout, base_url_override=base_url, token_override=token, env_file=env_file)
        if code and not _is_route_missing(code, res) and isinstance(res, dict):
            res["transport"] = "http"
            res.setdefault("ok", 200 <= code < 300)
            return res
        if _allow_cdp_fallback(base_url):
            js = f"""(async () => {{
{RESOLVE_TARGET_JS}
  const aid = resolveAccountId({json.dumps(rtarget)});
  try {{
    const quota = await window.electron.muse.refreshQuota(aid);
    return {{ ok: true, accountId: aid, quota }};
  }} catch (e) {{
    return {{ ok: false, accountId: aid, error: String(e) }};
  }}
}})()"""
            return eval_botark_js(js, timeout=timeout)
        if isinstance(res, dict):
            res["transport"] = "http"
            res.setdefault("ok", 200 <= code < 300)
            return res
        return {"ok": False, "transport": "http", "error": f"http_{code}"}
    try:
        aid, _ = _agent_workspace(target)
    except ValueError as e:
        return {"ok": False, "transport": "local", "accountId": target, "error": str(e)}
    return {"ok": True, "transport": "local", "accountId": aid, "quota": {"mode": "local"}}


def get_proxy(target: str, timeout: int = 20, env_file: str | None = None, base_url: str | None = None, token: str | None = None) -> dict:
    mode, rtarget, _ = _resolve_target_for_backend(target, env_file=env_file, base_url=base_url)
    if mode == "http":
        code, res = _http_api_request("GET", f"/v1/muses/{urllib.parse.quote(rtarget, safe='')}/proxy", timeout=timeout, base_url_override=base_url, token_override=token, env_file=env_file)
        if code and not _is_route_missing(code, res) and isinstance(res, dict):
            res["transport"] = "http"
            res.setdefault("ok", 200 <= code < 300)
            return res
        if _allow_cdp_fallback(base_url):
            js = f"""(async () => {{
{RESOLVE_TARGET_JS}
  const aid = resolveAccountId({json.dumps(rtarget)});
  try {{
    const proxy = await window.electron.muse.getProxy(aid);
    return {{ ok: true, accountId: aid, proxy }};
  }} catch (e) {{
    return {{ ok: false, accountId: aid, error: String(e) }};
  }}
}})()"""
            return eval_botark_js(js, timeout=timeout)
        if isinstance(res, dict):
            res["transport"] = "http"
            res.setdefault("ok", 200 <= code < 300)
            return res
        return {"ok": False, "transport": "http", "error": f"http_{code}"}
    try:
        aid, _ = _agent_workspace(target)
    except ValueError as e:
        return {"ok": False, "transport": "local", "accountId": target, "error": str(e)}
    return {"ok": True, "transport": "local", "accountId": aid, "proxy": {"mode": "direct"}}


def set_proxy(target: str, config: dict, disconnect_first: bool = False, timeout: int = 30, env_file: str | None = None, base_url: str | None = None, token: str | None = None) -> dict:
    mode, rtarget, _ = _resolve_target_for_backend(target, env_file=env_file, base_url=base_url)
    if mode == "http":
        code, res = _http_api_request("POST", f"/v1/muses/{urllib.parse.quote(rtarget, safe='')}/proxy", {"config": config, "disconnectFirst": bool(disconnect_first)}, timeout=timeout, base_url_override=base_url, token_override=token, env_file=env_file)
        if code and not _is_route_missing(code, res) and isinstance(res, dict):
            res["transport"] = "http"
            res.setdefault("ok", 200 <= code < 300)
            return res
        if _allow_cdp_fallback(base_url):
            js = f"""(async () => {{
{RESOLVE_TARGET_JS}
  const aid = resolveAccountId({json.dumps(rtarget)});
  try {{
    if ({json.dumps(bool(disconnect_first))}) await window.electron.muse.disconnect(aid).catch(() => void 0);
    const proxy = await window.electron.muse.setProxy(aid, {json.dumps(config)});
    return {{ ok: true, accountId: aid, proxy }};
  }} catch (e) {{
    return {{ ok: false, accountId: aid, error: String(e) }};
  }}
}})()"""
            return eval_botark_js(js, timeout=timeout)
        if isinstance(res, dict):
            res["transport"] = "http"
            res.setdefault("ok", 200 <= code < 300)
            return res
        return {"ok": False, "transport": "http", "error": f"http_{code}"}
    return {"ok": False, "transport": "local", "error": "set_proxy requires remote Muse account"}


def list_proxy_pool(timeout: int = 20, env_file: str | None = None, base_url: str | None = None, token: str | None = None) -> dict:
    if get_backend(env_file) == "http" or base_url:
        code, res = _http_api_request("GET", "/v1/proxy-pool", timeout=timeout, base_url_override=base_url, token_override=token, env_file=env_file)
        if code and not _is_route_missing(code, res) and isinstance(res, dict):
            res["transport"] = "http"
            res.setdefault("ok", 200 <= code < 300)
            return res
        if _allow_cdp_fallback(base_url):
            js = """(async () => {
  try {
    const pool = await window.electron.muse.listProxyPool();
    const items = Array.isArray(pool) ? pool : (pool?.items || []);
    return { ok: true, items };
  } catch (e) {
    return { ok: false, error: String(e) };
  }
})()"""
            return eval_botark_js(js, timeout=timeout)
        if isinstance(res, dict):
            res["transport"] = "http"
            res.setdefault("ok", 200 <= code < 300)
            return res
        return {"ok": False, "transport": "http", "error": f"http_{code}"}
    return {"ok": True, "transport": "local", "items": []}


def test_proxy_pool(ids=None, timeout: int = 90, env_file: str | None = None, base_url: str | None = None, token: str | None = None) -> dict:
    if get_backend(env_file) == "http" or base_url:
        payload = {"ids": list(ids)} if ids is not None else {}
        code, res = _http_api_request("POST", "/v1/proxy-pool/test", payload, timeout=timeout, base_url_override=base_url, token_override=token, env_file=env_file)
        if code and not _is_route_missing(code, res) and isinstance(res, dict):
            res["transport"] = "http"
            res.setdefault("ok", 200 <= code < 300)
            return res
        if _allow_cdp_fallback(base_url):
            js = f"""(async () => {{
  try {{
    const results = await window.electron.muse.testProxyPool({json.dumps(list(ids) if ids is not None else None)});
    return {{ ok: true, results: results || {{}} }};
  }} catch (e) {{
    return {{ ok: false, error: String(e) }};
  }}
}})()"""
            return eval_botark_js(js, timeout=timeout)
        if isinstance(res, dict):
            res["transport"] = "http"
            res.setdefault("ok", 200 <= code < 300)
            return res
        return {"ok": False, "transport": "http", "error": f"http_{code}"}
    return {"ok": True, "transport": "local", "results": {}}


def import_proxy_pool(raw_text: str, default_mode: str = "http", timeout: int = 30, env_file: str | None = None, base_url: str | None = None, token: str | None = None) -> dict:
    if get_backend(env_file) == "http" or base_url:
        payload = {"rawText": raw_text, "defaultMode": default_mode}
        code, res = _http_api_request("POST", "/v1/proxy-pool/import", payload, timeout=timeout, base_url_override=base_url, token_override=token, env_file=env_file)
        if code and not _is_route_missing(code, res) and isinstance(res, dict):
            res["transport"] = "http"
            res.setdefault("ok", 200 <= code < 300)
            return res
        if _allow_cdp_fallback(base_url):
            js = f"""(async () => {{
  try {{
    const result = await window.electron.muse.importProxyPool({json.dumps(raw_text)}, {json.dumps(default_mode)});
    return {{ ok: true, result }};
  }} catch (e) {{
    return {{ ok: false, error: String(e) }};
  }}
}})()"""
            return eval_botark_js(js, timeout=timeout)
        if isinstance(res, dict):
            res["transport"] = "http"
            res.setdefault("ok", 200 <= code < 300)
            return res
        return {"ok": False, "transport": "http", "error": f"http_{code}"}
    return {"ok": False, "transport": "local", "error": "import_proxy_pool requires WORKER_TRANSPORT=http"}
