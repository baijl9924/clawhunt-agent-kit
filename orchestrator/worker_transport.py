#!/usr/bin/env python3
"""Pluggable Worker Transport supporting both Local Workspaces and Remote HTTP Control APIs.

Backends (selected via `WORKER_TRANSPORT` in `.env` or environment):
  1. `local` (default, zero proprietary dependencies):
     - Reads fleet roster from `config/fleet.json` (or `config/fleet.example.json`).
     - Maps each agent to an isolated directory `./workspaces/<accountId>/`.
     - `fs_list` / `fs_read_bytes` / `fs_write_bytes` operate strictly inside that agent's
       workspace directory (path-traversal protected).
     - `send_message` writes the prompt to `inbox/<timestamp>.md`, appends to
       `inbox/messages.jsonl`, optionally executes `WORKER_DISPATCH_CMD` (e.g. Claude Code,
       OpenClaw, Codex, or custom CLI), and optionally mirrors a mail notification to Shared-Hub.
  2. `http` (remote Control API):
     - Calls an authenticated HTTP Control API (`WORKER_API_URL`, `WORKER_API_TOKEN`) exposing
       `/healthz`, `/v1/muses`, `/v1/groups`, `/v1/muses/:id/{fs/list,fs/read,fs/write,send,messages,wake,sleep,cancel,rpc,proxy,refresh-quota}`,
       `/v1/escalations`, and `/v1/proxy-pool`.
"""
import base64
import json
import os
import pathlib
import re
import shlex
import subprocess
import sys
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


def get_backend(env_file: str | None = None) -> str:
    val = common.get_setting("WORKER_TRANSPORT", "local", env_file=env_file).strip().lower()
    return "http" if val in ("http", "remote", "botark") else "local"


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


# ---------------------------------------------------------------------------
# Local Workspace Backend Helpers
# ---------------------------------------------------------------------------

def _resolve_local_agent(target: str) -> dict:
    doc = common.load_fleet_doc()
    agents = doc.get("agents") or []
    t_low = target.strip().lower()
    for a in agents:
        if not isinstance(a, dict):
            continue
        for key in ("accountId", "slug", "name", "bot_id"):
            val = str(a.get(key) or "").strip()
            if val and val.lower() == t_low:
                return a
    # Allow direct workspace directory name even if not yet listed in fleet.json
    safe = re.sub(r"[^a-zA-Z0-9._-]", "_", target.strip())
    return {
        "accountId": safe,
        "slug": safe,
        "name": safe,
        "group": "fleet",
        "groupName": "General Fleet",
        "status": "online",
    }


def _agent_workspace(target: str) -> tuple[str, pathlib.Path]:
    agent = _resolve_local_agent(target)
    aid = str(agent.get("accountId") or agent.get("slug") or target)
    ws = (common.WORKSPACES_DIR / aid).resolve()
    ws.mkdir(parents=True, exist_ok=True)
    return aid, ws


def _safe_rel_path(workspace: pathlib.Path, rel: str) -> pathlib.Path:
    cleaned = (rel or ".").strip().replace("\\", "/")
    if cleaned.startswith("/") or cleaned.startswith("~"):
        raise ValueError(f"Absolute paths are prohibited inside worker workspace: {rel!r}")
    resolved = (workspace / cleaned).resolve()
    try:
        resolved.relative_to(workspace)
    except ValueError:
        raise ValueError(f"Path traversal blocked: {rel!r}")
    return resolved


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


def list_workers(status: str = "", group: str = "", dormant: str = "", timeout: int = 20, env_file: str | None = None, base_url: str | None = None, token: str | None = None) -> dict:
    if get_backend(env_file) == "http" or base_url:
        qs = {k: v for k, v in (("status", status), ("group", group), ("dormant", dormant)) if v}
        suffix = ("?" + urllib.parse.urlencode(qs)) if qs else ""
        code, res = _http_api_request("GET", f"/v1/muses{suffix}", timeout=timeout, base_url_override=base_url, token_override=token, env_file=env_file)
        if isinstance(res, dict):
            res["transport"] = "http"
            res.setdefault("ok", 200 <= code < 300)
            return res
        return {"ok": False, "transport": "http", "error": f"http_{code}"}

    doc = common.load_fleet_doc()
    items = []
    for a in doc.get("agents") or []:
        if not isinstance(a, dict):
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
        items.append({
            "accountId": aid,
            "slug": a.get("slug") or aid,
            "name": a.get("name") or aid,
            "group": a.get("group") or "fleet",
            "groupName": grp or "General Fleet",
            "github_user": a.get("github_user") or "",
            "status": st,
            "dormant": is_dormant,
            "workspace": str((common.WORKSPACES_DIR / aid).resolve()),
        })
    return {"ok": True, "transport": "local", "count": len(items), "muses": items, "workers": items}


# Backward-compatible alias used by proxy_pool_guardian.py
list_muses = list_workers


def list_groups(timeout: int = 20, env_file: str | None = None, base_url: str | None = None, token: str | None = None) -> dict:
    if get_backend(env_file) == "http" or base_url:
        code, res = _http_api_request("GET", "/v1/groups", timeout=timeout, base_url_override=base_url, token_override=token, env_file=env_file)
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


def fs_list(target: str, path: str = ".", timeout: int = 30, env_file: str | None = None, base_url: str | None = None, token: str | None = None) -> dict:
    rel = path or "."
    if get_backend(env_file) == "http" or base_url:
        q = urllib.parse.urlencode({"path": rel})
        code, res = _http_api_request("GET", f"/v1/muses/{urllib.parse.quote(target, safe='')}/fs/list?{q}", timeout=timeout, base_url_override=base_url, token_override=token, env_file=env_file)
        if isinstance(res, dict):
            res["transport"] = "http"
            res.setdefault("ok", 200 <= code < 300)
            return res
        return {"ok": False, "transport": "http", "error": f"http_{code}"}

    aid, ws = _agent_workspace(target)
    try:
        p = _safe_rel_path(ws, rel)
    except ValueError as e:
        return {"ok": False, "accountId": aid, "error": str(e)}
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
    if get_backend(env_file) == "http" or base_url:
        code, res = _http_api_request(
            "POST",
            f"/v1/muses/{urllib.parse.quote(target, safe='')}/fs/read",
            {"path": path, "offset": int(offset), "maxBytes": int(max_bytes), "chunkSize": int(chunk_size)},
            timeout=timeout,
            base_url_override=base_url,
            token_override=token,
            env_file=env_file,
        )
        if isinstance(res, dict):
            res["transport"] = "http"
            if not res.get("ok"):
                return res
            raw = base64.b64decode(res.pop("data_base64", "") or "")
            res["raw_bytes"] = raw
            res["bytes"] = len(raw)
            return res
        return {"ok": False, "transport": "http", "path": path, "error": f"http_{code}"}

    aid, ws = _agent_workspace(target)
    try:
        p = _safe_rel_path(ws, path)
    except ValueError as e:
        return {"ok": False, "accountId": aid, "path": path, "error": str(e)}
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
    if get_backend(env_file) == "http" or base_url:
        payload = {
            "path": path,
            "data_base64": base64.b64encode(data).decode("ascii"),
            "overwrite": bool(overwrite),
            "append": bool(append),
            "create_parent": bool(create_parent),
        }
        code, res = _http_api_request(
            "POST",
            f"/v1/muses/{urllib.parse.quote(target, safe='')}/fs/write",
            payload,
            timeout=timeout,
            base_url_override=base_url,
            token_override=token,
            env_file=env_file,
        )
        if isinstance(res, dict):
            res["transport"] = "http"
            res.setdefault("ok", 200 <= code < 300)
            return res
        return {"ok": False, "transport": "http", "error": f"http_{code}"}

    aid, ws = _agent_workspace(target)
    try:
        p = _safe_rel_path(ws, path)
    except ValueError as e:
        return {"ok": False, "accountId": aid, "path": path, "error": str(e)}
    if p.exists() and not overwrite and not append:
        return {"ok": False, "accountId": aid, "path": path, "error": "file_exists"}
    if create_parent:
        p.parent.mkdir(parents=True, exist_ok=True)
    if append:
        with open(p, "ab") as f:
            f.write(data)
    else:
        p.write_bytes(data)
    if ".secrets" in p.parts:
        try:
            os.chmod(p, 0o600)
        except OSError:
            pass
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
    if get_backend(env_file) == "http" or base_url:
        code, res = _http_api_request(
            "POST",
            f"/v1/muses/{urllib.parse.quote(target, safe='')}/send",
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

    aid, ws = _agent_workspace(target)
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
    if hook_tpl:
        cmd_str = hook_tpl.format(
            agent_id=shlex.quote(aid),
            workspace=shlex.quote(str(ws)),
            prompt_file=shlex.quote(str(prompt_path)),
        )
        if wait:
            try:
                proc = subprocess.run(cmd_str, shell=True, cwd=str(ws), capture_output=True, text=True, timeout=max(10, timeout_ms // 1000))
                reply_txt = (proc.stdout or proc.stderr or "").strip()
                with open(msg_log, "a", encoding="utf-8") as f:
                    f.write(json.dumps({"ts": datetime.now(timezone.utc).isoformat(), "role": "bot", "rc": proc.returncode, "text": reply_txt}, ensure_ascii=False) + "\n")
                hook_result = {"executed": True, "rc": proc.returncode, "reply": reply_txt[:2000]}
            except subprocess.TimeoutExpired:
                return {"ok": False, "transport": "local", "accountId": aid, "timedOut": True, "replyStatus": "timed_out", "promptFile": str(prompt_path)}
        else:
            subprocess.Popen(cmd_str, shell=True, cwd=str(ws), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            hook_result = {"executed": True, "background": True}

    return {
        "ok": True,
        "transport": "local",
        "accountId": aid,
        "accepted": True,
        "delivery": "local_hook" if hook_tpl else "local_inbox",
        "replyStatus": "completed" if (wait and hook_result and hook_result.get("rc") == 0) else "queued",
        "promptFile": str(prompt_path),
        "sharedHubMailed": hub_mailed,
        "hook": hook_result,
    }


def get_messages(target: str, limit: int = 20, env_file: str | None = None, base_url: str | None = None, token: str | None = None) -> dict:
    if get_backend(env_file) == "http" or base_url:
        code, res = _http_api_request("GET", f"/v1/muses/{urllib.parse.quote(target, safe='')}/messages?limit={int(limit)}", base_url_override=base_url, token_override=token, env_file=env_file)
        if isinstance(res, dict):
            res["transport"] = "http"
            res.setdefault("ok", 200 <= code < 300)
            return res
        return {"ok": False, "transport": "http", "error": f"http_{code}"}

    aid, ws = _agent_workspace(target)
    msg_log = ws / "inbox" / "messages.jsonl"
    msgs = []
    if msg_log.is_file():
        for line in msg_log.read_text(encoding="utf-8", errors="ignore").splitlines()[-int(limit):]:
            try:
                msgs.append(json.loads(line))
            except Exception:
                continue
    return {"ok": True, "transport": "local", "accountId": aid, "messages": msgs}


def get_escalations(env_file: str | None = None, base_url: str | None = None, token: str | None = None) -> dict:
    if get_backend(env_file) == "http" or base_url:
        code, res = _http_api_request("GET", "/v1/escalations", base_url_override=base_url, token_override=token, env_file=env_file)
        if isinstance(res, dict):
            res["transport"] = "http"
            res.setdefault("ok", 200 <= code < 300)
            return res
        return {"ok": False, "transport": "http", "error": f"http_{code}"}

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
                    escalations.append({"accountId": ws.name, "ts": m.get("ts"), "detail": hit.group(1)})
    return {"ok": True, "transport": "local", "escalations": escalations}


def wake(target: str, wait_ms: int = 12000, env_file: str | None = None, base_url: str | None = None, token: str | None = None) -> dict:
    if get_backend(env_file) == "http" or base_url:
        code, res = _http_api_request("POST", f"/v1/muses/{urllib.parse.quote(target, safe='')}/wake", {"waitOnlineMs": int(wait_ms)}, timeout=max(20, wait_ms // 1000 + 10), base_url_override=base_url, token_override=token, env_file=env_file)
        if isinstance(res, dict):
            res["transport"] = "http"
            res.setdefault("ok", 200 <= code < 300)
            return res
        return {"ok": False, "transport": "http", "error": f"http_{code}"}
    aid, _ = _agent_workspace(target)
    return {"ok": True, "transport": "local", "accountId": aid, "status": "online"}


def sleep(target: str, env_file: str | None = None, base_url: str | None = None, token: str | None = None) -> dict:
    if get_backend(env_file) == "http" or base_url:
        code, res = _http_api_request("POST", f"/v1/muses/{urllib.parse.quote(target, safe='')}/sleep", {}, base_url_override=base_url, token_override=token, env_file=env_file)
        if isinstance(res, dict):
            res["transport"] = "http"
            res.setdefault("ok", 200 <= code < 300)
            return res
        return {"ok": False, "transport": "http", "error": f"http_{code}"}
    aid, _ = _agent_workspace(target)
    return {"ok": True, "transport": "local", "accountId": aid, "status": "idle"}


def cancel(target: str, env_file: str | None = None, base_url: str | None = None, token: str | None = None) -> dict:
    if get_backend(env_file) == "http" or base_url:
        code, res = _http_api_request("POST", f"/v1/muses/{urllib.parse.quote(target, safe='')}/cancel", {}, base_url_override=base_url, token_override=token, env_file=env_file)
        if isinstance(res, dict):
            res["transport"] = "http"
            res.setdefault("ok", 200 <= code < 300)
            return res
        return {"ok": False, "transport": "http", "error": f"http_{code}"}
    aid, _ = _agent_workspace(target)
    return {"ok": True, "transport": "local", "accountId": aid, "cancelled": True}


def rpc_call(target: str, method: str, params=None, timeout: int = 45, env_file: str | None = None, base_url: str | None = None, token: str | None = None) -> dict:
    params = params if isinstance(params, dict) else {}
    if get_backend(env_file) == "http" or base_url:
        code, res = _http_api_request("POST", f"/v1/muses/{urllib.parse.quote(target, safe='')}/rpc", {"method": method, "params": params}, timeout=timeout, base_url_override=base_url, token_override=token, env_file=env_file)
        if isinstance(res, dict):
            res["transport"] = "http"
            res.setdefault("ok", 200 <= code < 300)
            return res
        return {"ok": False, "transport": "http", "error": f"http_{code}"}
    if method == "fs.list":
        return fs_list(target, params.get("path", "."), timeout=timeout)
    return {"ok": False, "transport": "local", "error": f"rpc method {method!r} requires WORKER_TRANSPORT=http"}


def refresh_quota(target: str, timeout: int = 30, env_file: str | None = None, base_url: str | None = None, token: str | None = None) -> dict:
    if get_backend(env_file) == "http" or base_url:
        code, res = _http_api_request("POST", f"/v1/muses/{urllib.parse.quote(target, safe='')}/refresh-quota", {}, timeout=timeout, base_url_override=base_url, token_override=token, env_file=env_file)
        if isinstance(res, dict):
            res["transport"] = "http"
            res.setdefault("ok", 200 <= code < 300)
            return res
        return {"ok": False, "transport": "http", "error": f"http_{code}"}
    aid, _ = _agent_workspace(target)
    return {"ok": True, "transport": "local", "accountId": aid, "quota": {"mode": "local"}}


def get_proxy(target: str, timeout: int = 20, env_file: str | None = None, base_url: str | None = None, token: str | None = None) -> dict:
    if get_backend(env_file) == "http" or base_url:
        code, res = _http_api_request("GET", f"/v1/muses/{urllib.parse.quote(target, safe='')}/proxy", timeout=timeout, base_url_override=base_url, token_override=token, env_file=env_file)
        if isinstance(res, dict):
            res["transport"] = "http"
            res.setdefault("ok", 200 <= code < 300)
            return res
        return {"ok": False, "transport": "http", "error": f"http_{code}"}
    aid, _ = _agent_workspace(target)
    return {"ok": True, "transport": "local", "accountId": aid, "proxy": {"mode": "direct"}}


def set_proxy(target: str, config: dict, disconnect_first: bool = False, timeout: int = 30, env_file: str | None = None, base_url: str | None = None, token: str | None = None) -> dict:
    if get_backend(env_file) == "http" or base_url:
        code, res = _http_api_request("POST", f"/v1/muses/{urllib.parse.quote(target, safe='')}/proxy", {"config": config, "disconnectFirst": bool(disconnect_first)}, timeout=timeout, base_url_override=base_url, token_override=token, env_file=env_file)
        if isinstance(res, dict):
            res["transport"] = "http"
            res.setdefault("ok", 200 <= code < 300)
            return res
        return {"ok": False, "transport": "http", "error": f"http_{code}"}
    return {"ok": False, "transport": "local", "error": "set_proxy requires WORKER_TRANSPORT=http"}


def list_proxy_pool(timeout: int = 20, env_file: str | None = None, base_url: str | None = None, token: str | None = None) -> dict:
    if get_backend(env_file) == "http" or base_url:
        code, res = _http_api_request("GET", "/v1/proxy-pool", timeout=timeout, base_url_override=base_url, token_override=token, env_file=env_file)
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
        if isinstance(res, dict):
            res["transport"] = "http"
            res.setdefault("ok", 200 <= code < 300)
            return res
        return {"ok": False, "transport": "http", "error": f"http_{code}"}
    return {"ok": False, "transport": "local", "error": "import_proxy_pool requires WORKER_TRANSPORT=http"}
