#!/usr/bin/env python3
"""Portable project root, .env, and runtime path resolution for ClawHunt Agent Kit."""
import json
import os
import pathlib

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
