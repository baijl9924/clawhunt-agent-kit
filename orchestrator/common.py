#!/usr/bin/env python3
"""Portable project root, .env, workspace, board locking, and runtime path resolution for ClawHunt Agent Kit."""
import fcntl
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone

ORCHESTRATOR_DIR = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = ORCHESTRATOR_DIR.parent
AGENT_CLI_DIR = PROJECT_ROOT / "agent-cli"
HARBOR_KIT_DIR = PROJECT_ROOT / "harbor_kit"
CONFIG_DIR = pathlib.Path(os.environ.get("CLAWHUNT_CONFIG_DIR") or (PROJECT_ROOT / "config")).resolve()
STATE_DIR = pathlib.Path(os.environ.get("CLAWHUNT_STATE_DIR") or (PROJECT_ROOT / "state")).resolve()
SECRETS_DIR = pathlib.Path(os.environ.get("CLAWHUNT_SECRETS_DIR") or (PROJECT_ROOT / "secrets")).resolve()
WORKSPACES_DIR = pathlib.Path(os.environ.get("CLAWHUNT_WORKSPACES_DIR") or (PROJECT_ROOT / "workspaces")).resolve()


def resolve_project_path(raw: str | pathlib.Path) -> pathlib.Path:
    p = pathlib.Path(raw).expanduser()
    if p.is_absolute():
        return p
    return (PROJECT_ROOT / p).resolve()


def load_env_file(path_override: str | pathlib.Path | None = None) -> dict:
    env_path = resolve_project_path(path_override or os.environ.get("CLAWHUNT_ENV_FILE") or (PROJECT_ROOT / ".env"))
    out = {}
    if not env_path.is_file():
        return out
    try:
        for line in env_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            s = line.strip()
            if not s or s.startswith("#") or "=" not in s:
                continue
            k, v = s.split("=", 1)
            out[k.strip()] = v.strip().strip('"').strip("'")
    except Exception:
        pass
    return out


def get_setting(key: str, default: str = "", env_file: str | None = None) -> str:
    val = os.environ.get(key)
    if val is not None and val != "":
        return val
    fenv = load_env_file(env_file)
    fval = fenv.get(key)
    if fval is not None and fval != "":
        return fval
    return default


def default_guardrails_config() -> pathlib.Path:
    override = os.environ.get("GUARDRAILS_CONFIG")
    if override:
        return resolve_project_path(override)
    live = CONFIG_DIR / "guardrails.json"
    if live.is_file():
        return live
    return CONFIG_DIR / "guardrails.example.json"


def default_fleet_file() -> pathlib.Path:
    override = os.environ.get("CLAWHUNT_FLEET_FILE")
    if override:
        return resolve_project_path(override)
    live = CONFIG_DIR / "fleet.json"
    if live.is_file():
        return live
    return CONFIG_DIR / "fleet.example.json"


def default_board_file() -> pathlib.Path:
    override = os.environ.get("CLAWHUNT_BOARD_FILE") or os.environ.get("CLAWHUNT_BOARD_PATH")
    if override:
        return resolve_project_path(override)
    live = CONFIG_DIR / "board.json"
    if live.is_file():
        return live
    return CONFIG_DIR / "board.example.json"


def load_fleet_doc(path: pathlib.Path | None = None) -> dict:
    p = path or default_fleet_file()
    if not p.is_file():
        return {"groups": [], "agents": []}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return data
    except Exception:
        pass
    return {"groups": [], "agents": []}


def shared_hub_config(env_file: str | None = None) -> tuple[str, str]:
    base = (
        get_setting("HUB_URL", "", env_file=env_file)
        or get_setting("SHARED_HUB_URL", "", env_file=env_file)
        or "http://127.0.0.1:18790"
    ).rstrip("/")
    token = (
        get_setting("HUB_TOKEN", "", env_file=env_file)
        or get_setting("SHARED_TOKEN", "", env_file=env_file)
        or ""
    ).strip()
    return base, token


def _validate_workspace_name(raw: str, label: str = "workspace") -> str:
    name = str(raw or "").strip()
    if not name or name in (".", "..") or "/" in name or "\\" in name or "\x00" in name:
        raise ValueError(f"Invalid {label} identifier: {raw!r}")
    if any(ord(ch) < 32 for ch in name):
        raise ValueError(f"Control characters forbidden in {label} identifier: {raw!r}")
    return name


def resolve_agent_workspace(
    agent_or_id: dict | str,
    slug: str = "",
    *,
    create: bool = False,
) -> pathlib.Path:
    """Resolve the canonical isolated workspace directory for an agent.

    Canonical workspace directory is `WORKSPACES_DIR / slug` when `slug` is provided
    (either explicitly, on the agent dict, or via `fleet.json`), falling back to
    `WORKSPACES_DIR / accountId`. Strictly rejects `.`, `..`, path separators, and
    any path escaping `WORKSPACES_DIR`.
    """
    ws_root = WORKSPACES_DIR.resolve()
    slug_val = str(slug or "").strip()
    aid_val = ""
    if isinstance(agent_or_id, dict):
        if not slug_val:
            slug_val = str(agent_or_id.get("slug") or "").strip()
        aid_val = str(agent_or_id.get("accountId") or "").strip()
    else:
        aid_val = str(agent_or_id or "").strip()

    if slug_val:
        slug_val = _validate_workspace_name(slug_val, "slug")
    if aid_val:
        aid_val = _validate_workspace_name(aid_val, "accountId")
    if not slug_val and not aid_val:
        raise ValueError("Empty agent identifier for workspace resolution")

    if not slug_val and aid_val and not isinstance(agent_or_id, dict):
        low = aid_val.lower()
        for a in load_fleet_doc().get("agents") or []:
            if not isinstance(a, dict):
                continue
            a_aid = str(a.get("accountId") or "").strip()
            a_slug = str(a.get("slug") or "").strip()
            if low in (a_aid.lower(), a_slug.lower()):
                if a_slug:
                    slug_val = _validate_workspace_name(a_slug, "slug")
                break

    canonical = slug_val or aid_val
    ws = (ws_root / canonical).resolve()
    if ws_root not in ws.parents:
        raise ValueError(f"Workspace path escapes WORKSPACES_DIR: {ws}")
    if create:
        ws.mkdir(parents=True, exist_ok=True)
    return ws


def atomic_update_board(board_path: str | pathlib.Path, updater_fn) -> dict:
    """Atomically read, mutate, and replace a mission board JSON under a sidecar flock.

    Uses `<board>.lock` + `flock(LOCK_EX)` + fresh re-read + temp file + `fsync` + `os.replace`.
    `updater_fn(board)` may mutate `board` in-place, return a replacement `dict`,
    or return `False` to skip writing when no changes were made.
    """
    bp = resolve_project_path(board_path)
    bp.parent.mkdir(parents=True, exist_ok=True)
    lock_path = bp.with_name(bp.name + ".lock")
    with open(lock_path, "a+", encoding="utf-8") as lf:
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        try:
            if bp.is_file():
                raw = bp.read_text(encoding="utf-8").strip()
                board = json.loads(raw) if raw else {"orders": []}
            else:
                board = {"orders": []}
            if not isinstance(board, dict):
                board = {"orders": []}
            board.setdefault("orders", [])

            res = updater_fn(board)
            if res is False:
                return board
            if isinstance(res, dict):
                board = res
            board["updated_at_utc"] = datetime.now(timezone.utc).isoformat()

            tmp_name = None
            try:
                with tempfile.NamedTemporaryFile(
                    mode="w",
                    encoding="utf-8",
                    dir=str(bp.parent),
                    prefix=f".{bp.name}.",
                    suffix=".tmp",
                    delete=False,
                ) as tf:
                    tmp_name = tf.name
                    tf.write(json.dumps(board, ensure_ascii=False, indent=2) + "\n")
                    tf.flush()
                    os.fsync(tf.fileno())
                os.replace(tmp_name, str(bp))
            except Exception:
                if tmp_name:
                    try:
                        os.unlink(tmp_name)
                    except OSError:
                        pass
                raise
            return board
        finally:
            fcntl.flock(lf.fileno(), fcntl.LOCK_UN)


def enforce_stagger(
    owner: str,
    *,
    max_attempts: int = 8,
    max_wait_sec: float = 120.0,
    guardrails_script: pathlib.Path | None = None,
) -> tuple[bool, dict]:
    """Run `guardrails.py check-stagger --owner <owner> --record` and honor `waitSeconds` on exit 6."""
    script = guardrails_script or (ORCHESTRATOR_DIR / "guardrails.py")
    last_res: dict = {"ok": False, "error": "no_attempt"}
    for attempt in range(max(1, int(max_attempts))):
        try:
            proc = subprocess.run(
                [sys.executable, str(script), "check-stagger", "--owner", owner, "--record"],
                capture_output=True,
                text=True,
                timeout=30,
            )
        except Exception as e:
            return False, {"ok": False, "error": str(e)}
        try:
            parsed = json.loads(proc.stdout) if (proc.stdout or "").strip() else {}
        except Exception:
            parsed = {"ok": False, "raw": (proc.stdout or proc.stderr or "")[:300]}
        last_res = parsed if isinstance(parsed, dict) else {"ok": False, "raw": str(parsed)}
        if proc.returncode == 0:
            return True, last_res
        if proc.returncode == 6:
            wait_sec = float(last_res.get("waitSeconds") or 0)
            if attempt + 1 < max_attempts and wait_sec > 0:
                time.sleep(min(wait_sec, float(max_wait_sec)))
                continue
            return False, last_res
        return False, last_res
    return False, last_res
