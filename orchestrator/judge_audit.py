#!/usr/bin/env python3
"""Layout-agnostic Host Judge objective auditor (PASS / FAIL) for ClawHunt deliveries.

Verifies ONLY objective safety, compliance, and build integrity without prescribing
repository structure, file naming conventions, prose style, or commit messages:
  1. Platform precheck floor: `would_pass=true`, `critic.passed=true`, `critic.score >= --min-score`, `defects=[]`.
  2. Owner-aware secret & sibling-identity scan (`guardrails.py scan --owner`).
  3. Polyglot license, copyleft, secret & PII compliance (`harbor_kit/check_licenses.py`).
  4. Opportunistic artifact checks (run ONLY if those artifacts exist in the repo):
     - Existing `SHA256SUMS` / `checksums.sha256` verified via `harbor_kit/sha256_manifest.py`
     - Existing `milestones/DAG.json` verified via `harbor_kit/verify_milestones.py`
     - Existing `rubric.yaml` validated via `harbor_kit/rubric_engine.py`
  5. Cross-account MinHash dedup (`<= 0.35` on delivery report and source files).
  6. Isolated containerized Docker verification (`--docker-policy always|sample|skip`):
     if a `Dockerfile` or `docker-compose.yml` exists, runs cold `--no-cache` build and
     isolated `--network=none --cap-drop=ALL` container verification (never executes
     untrusted repo scripts on the host).
"""
import argparse
import hashlib
import json
import os
import pathlib
import random
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
HARBOR_KIT = SCRIPT_DIR.parent / "harbor_kit"
AGENT_CLI = SCRIPT_DIR.parent / "agent-cli"
sys.path.insert(0, str(SCRIPT_DIR))
sys.path.insert(0, str(HARBOR_KIT))
sys.path.insert(0, str(AGENT_CLI))
import common  # noqa: E402
import delivery_gates  # noqa: E402
import hub_tasks  # noqa: E402
import rubric_engine as harbor_rubric  # noqa: E402
import substance_gate as sg  # noqa: E402
import worker_transport as wt  # noqa: E402

GITHUB_REPO_URL_RE = re.compile(r"^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:\.git)?/?$")
COMMIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")

KNOWN_COPYLEFT_PYPI = {
    "psycopg2": "LGPL-3.0",
    "psycopg2-binary": "LGPL-3.0",
    "certifi": "MPL-2.0",
    "chardet": "LGPL-2.1",
    "mysqlclient": "GPL-2.0",
    "mysql-connector-python": "GPL-2.0",
    "pymupdf": "AGPL-3.0",
    "fitz": "AGPL-3.0",
    "ultralytics": "AGPL-3.0",
    "scapy": "GPL-2.0",
    "fuzzywuzzy": "GPL-2.0",
    "python-levenshtein": "GPL-2.0",
    "unidecode": "GPL-2.0",
    "pylint": "GPL-2.0",
    "pygobject": "LGPL-2.1",
    "pycairo": "LGPL-2.1",
    "paramiko": "LGPL-2.1",
    "pyside6": "LGPL-3.0",
    "pyside2": "LGPL-3.0",
    "fpdf2": "LGPL-3.0",
    "hypothesis": "MPL-2.0",
    "pathspec": "MPL-2.0",
    "pyqt5": "GPL-3.0",
    "pyqt6": "GPL-3.0",
    "reportlab-gpl": "GPL-3.0",
}


def run_cmd(cmd, cwd=None, timeout=180, env=None, clean_env: bool = False):
    if clean_env:
        merged_env = {
            "PATH": os.environ.get("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"),
            "HOME": os.environ.get("HOME", "/root"),
            "LANG": "C.UTF-8",
        }
    else:
        merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    try:
        p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout, env=merged_env)
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired as exc:
        return -1, (exc.stdout or "") if isinstance(exc.stdout, str) else "", f"timeout after {timeout}s"


def should_run_docker(policy: str, sample_rate: float, account_id: str, pid: int) -> bool:
    if policy == "always":
        return True
    if policy == "skip":
        return False
    rate = max(0.0, min(1.0, float(sample_rate)))
    if rate <= 0.0:
        return False
    if rate >= 1.0:
        return True
    bucket = int(hashlib.sha256(f"{account_id}:{pid}".encode("utf-8")).hexdigest()[:8], 16) / float(0xFFFFFFFF)
    return bucket < rate


def detect_manifest(repo_dir: pathlib.Path, preferred: str = "") -> str | None:
    if preferred:
        pref_rel = preferred.strip().lstrip("./")
        if pref_rel and (repo_dir / pref_rel).is_file():
            return pref_rel
    for fp in sorted(repo_dir.rglob("*")):
        if not fp.is_file() or any(part in (".git", "node_modules", "__pycache__") for part in fp.parts):
            continue
        if fp.name in ("SHA256SUMS", "checksums.sha256"):
            return fp.relative_to(repo_dir).as_posix()
    return None


def _parse_compose_yaml_full(compose_text: str) -> dict:
    """Stdlib YAML parser extracting services (build/image/network_mode/networks) and top-level networks."""
    services: dict[str, dict] = {}
    networks: dict[str, dict] = {}
    section: str | None = None
    section_indent = -1
    cur_item: str | None = None
    item_indent = -1
    sub_block: str | None = None
    sub_indent = -1

    for raw_ln in compose_text.splitlines():
        if not raw_ln.strip() or raw_ln.lstrip().startswith("#"):
            continue
        indent = len(raw_ln) - len(raw_ln.lstrip(" "))
        stripped = raw_ln.strip()

        if section is None or indent <= section_indent:
            sub_block = None
            cur_item = None
            if stripped == "services:" or stripped.startswith("services: "):
                section = "services"
                section_indent = indent
            elif stripped == "networks:" or stripped.startswith("networks: "):
                section = "networks"
                section_indent = indent
            else:
                section = None
                section_indent = indent
            continue

        if section == "services":
            if cur_item is None or indent <= item_indent:
                sub_block = None
                m = re.match(r"^([A-Za-z0-9_.-]+)\s*:\s*(?:#.*)?$", stripped)
                if m:
                    cur_item = m.group(1)
                    item_indent = indent
                    services[cur_item] = {
                        "image": "",
                        "has_build": False,
                        "network_mode": "",
                        "networks": [],
                        "command": "",
                    }
                continue

            if sub_block == "networks":
                if indent <= sub_indent:
                    sub_block = None
                else:
                    if stripped.startswith("- "):
                        net_name = stripped[2:].split("#", 1)[0].strip().strip("\"'")
                        if net_name and net_name not in services[cur_item]["networks"]:
                            services[cur_item]["networks"].append(net_name)
                    else:
                        nm = re.match(r"^([A-Za-z0-9_.-]+)\s*:", stripped)
                        if nm and nm.group(1) not in services[cur_item]["networks"]:
                            services[cur_item]["networks"].append(nm.group(1))
                    continue

            if stripped.startswith("image:"):
                services[cur_item]["image"] = stripped.split(":", 1)[1].split("#", 1)[0].strip().strip("\"'")
            elif stripped.startswith("build:"):
                services[cur_item]["has_build"] = True
            elif stripped.startswith("network_mode:"):
                services[cur_item]["network_mode"] = stripped.split(":", 1)[1].split("#", 1)[0].strip().strip("\"'")
            elif stripped.startswith("command:"):
                services[cur_item]["command"] = stripped.split(":", 1)[1].strip()
            elif stripped.startswith("networks:"):
                inline_val = stripped.split(":", 1)[1].split("#", 1)[0].strip()
                if inline_val.startswith("[") and inline_val.endswith("]"):
                    for part in inline_val[1:-1].split(","):
                        n = part.strip().strip("\"'")
                        if n and n not in services[cur_item]["networks"]:
                            services[cur_item]["networks"].append(n)
                elif not inline_val:
                    sub_block = "networks"
                    sub_indent = indent

        elif section == "networks":
            if cur_item is None or indent <= item_indent:
                m = re.match(r"^([A-Za-z0-9_.-]+)\s*:\s*(.*)$", stripped)
                if m:
                    cur_item = m.group(1)
                    item_indent = indent
                    inline_ext = bool(re.search(r"\bexternal\s*:\s*(?:true|yes|1)\b", m.group(2), re.I))
                    networks[cur_item] = {"external": inline_ext}
                continue
            if stripped.startswith("external:"):
                val = stripped.split(":", 1)[1].split("#", 1)[0].strip().strip("\"'").lower()
                if val in ("true", "yes", "1", ""):
                    networks[cur_item]["external"] = True

    return {"services": services, "networks": networks}


def _inspect_compose_config(compose_file: pathlib.Path, proj_name: str, repo_dir: pathlib.Path, env_extra: dict) -> dict:
    """Inspect compose services and networks via `docker compose config --format json` with YAML fallback."""
    yaml_parsed = _parse_compose_yaml_full(compose_file.read_text(encoding="utf-8", errors="ignore"))
    rc, out, _ = run_cmd(
        ["docker", "compose", "-p", proj_name, "-f", str(compose_file), "config", "--format", "json"],
        cwd=repo_dir,
        timeout=30,
        env=env_extra,
        clean_env=True,
    )
    if rc != 0 or not out.strip():
        return yaml_parsed
    try:
        cfg = json.loads(out)
    except Exception:
        return yaml_parsed
    if not isinstance(cfg, dict) or not isinstance(cfg.get("services"), dict):
        return yaml_parsed

    services: dict[str, dict] = {}
    for sname, sobj in cfg["services"].items():
        if not isinstance(sobj, dict):
            continue
        raw_nets = sobj.get("networks")
        net_list: list[str] = []
        if isinstance(raw_nets, dict):
            net_list = [str(k) for k in raw_nets.keys()]
        elif isinstance(raw_nets, list):
            net_list = [str(x) for x in raw_nets if isinstance(x, str)]
        services[str(sname)] = {
            "image": str(sobj.get("image") or ""),
            "has_build": bool(sobj.get("build")),
            "network_mode": str(sobj.get("network_mode") or "").strip(),
            "networks": net_list,
            "command": str(sobj.get("command") or ""),
        }

    networks: dict[str, dict] = {}
    raw_top_nets = cfg.get("networks")
    if isinstance(raw_top_nets, dict):
        for nname, nobj in raw_top_nets.items():
            ext_flag = False
            if isinstance(nobj, dict):
                ext_val = nobj.get("external")
                ext_flag = bool(ext_val) if not isinstance(ext_val, str) else ext_val.lower() not in ("false", "0", "no", "")
            networks[str(nname)] = {"external": ext_flag}

    # Merge any raw YAML external flags or network_mode entries in case compose normalized them
    for nname, nmeta in yaml_parsed["networks"].items():
        networks.setdefault(nname, {"external": False})
        if nmeta.get("external"):
            networks[nname]["external"] = True
    for sname, smeta in yaml_parsed["services"].items():
        if sname in services and not services[sname]["network_mode"] and smeta.get("network_mode"):
            services[sname]["network_mode"] = smeta["network_mode"]

    return {"services": services, "networks": networks}


def _validate_compose_isolation(compose_meta: dict) -> tuple[list[str], list[str]]:
    """Validate compose networks/network_mode against egress bypasses and return `(errors, all_network_names)`."""
    services = compose_meta.get("services") or {}
    networks = compose_meta.get("networks") or {}
    errors: list[str] = []
    all_nets: set[str] = {"default"}

    for nname, nmeta in networks.items():
        all_nets.add(nname)
        if isinstance(nmeta, dict) and nmeta.get("external"):
            errors.append(
                f"compose isolation violation: network '{nname}' declares external: true (cannot enforce internal: true)"
            )

    for sname, smeta in services.items():
        for net in smeta.get("networks") or []:
            all_nets.add(net)
        nmode = (smeta.get("network_mode") or "").strip()
        if not nmode:
            continue
        low = nmode.lower()
        if low == "none":
            continue
        if low.startswith("service:"):
            target_svc = nmode.split(":", 1)[1].strip()
            if target_svc in services:
                continue
        errors.append(
            f"compose isolation violation: service '{sname}' sets forbidden network_mode={nmode!r}"
        )

    return errors, sorted(all_nets)


def _write_internal_networks_override(all_nets: list[str], suffix: str) -> pathlib.Path:
    override_file = pathlib.Path(tempfile.gettempdir()) / f"chjudge_net_{suffix}.yml"
    lines = ["networks:"]
    for nname in all_nets:
        safe_net = re.sub(r"[^A-Za-z0-9_.-]", "", nname)
        if safe_net:
            lines.append(f"  {safe_net}:")
            lines.append("    internal: true")
    override_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return override_file


def _write_verify_sec_override(app_service_name: str, suffix: str) -> pathlib.Path:
    sec_file = pathlib.Path(tempfile.gettempdir()) / f"chjudge_sec_{suffix}.yml"
    safe_svc = re.sub(r"[^A-Za-z0-9_.-]", "", app_service_name)
    lines = [
        "services:",
        f"  {safe_svc}:",
        "    cap_drop:",
        "      - ALL",
        "    security_opt:",
        "      - no-new-privileges:true",
    ]
    sec_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return sec_file


def _select_built_app_service(services: dict[str, dict]) -> tuple[str | None, list[str]]:
    """Select the primary built application service via `build:` metadata (never backing images)."""
    built_services = [sname for sname, meta in services.items() if meta.get("has_build")]
    if not built_services:
        return None, []
    non_backing = [
        sname for sname in built_services
        if delivery_gates._detect_backing_kind(services[sname].get("image") or "") is None
    ]
    pool = non_backing or built_services
    preferred_names = ("app", "api", "backend", "server", "web", "service", "solver", "worker", "main", "cli")
    for pref in preferred_names:
        for sname in pool:
            if sname.lower() == pref or sname.lower().startswith(pref + "-") or sname.lower().startswith(pref + "_"):
                return sname, built_services
    return pool[0], built_services


OUTER_DOCKER_CMD_RE = re.compile(r"\bdocker(?:\s+compose|-compose)?\b", re.I)
VERIFY_SCRIPT_CANDIDATES = (
    "verification/run_all.sh",
    "scripts/verify_all.sh",
    "scripts/verify.sh",
    "audit/verify_all.sh",
    "verifier/test.sh",
    "verifier/verify.sh",
    "verify_all.sh",
)


def _detect_auto_verify_cmd(repo_dir: pathlib.Path) -> str:
    """Detect in-container verify script or polyglot test command; fail closed (exit 127) if runner missing."""
    skip_dirs = {".git", "node_modules", "__pycache__", ".venv", "venv", "target", ".build", "bin", "obj", "dist", "build"}

    def _has_glob(pattern: str) -> bool:
        for fp in repo_dir.rglob(pattern):
            if fp.is_file() and not any(p in skip_dirs for p in fp.relative_to(repo_dir).parts[:-1]):
                return True
        return False

    for cand in VERIFY_SCRIPT_CANDIDATES:
        fp = repo_dir / cand
        if not fp.is_file():
            continue
        txt = fp.read_text(encoding="utf-8", errors="ignore")
        non_comment = "\n".join(ln for ln in txt.splitlines() if not ln.lstrip().startswith("#"))
        if OUTER_DOCKER_CMD_RE.search(non_comment):
            continue
        q_cand = shlex.quote(cand)
        return f"if command -v bash >/dev/null 2>&1; then bash {q_cand}; else sh {q_cand}; fi"

    if (repo_dir / "pytest.ini").is_file() or (repo_dir / "pyproject.toml").is_file() or _has_glob("test_*.py") or _has_glob("*_test.py"):
        return (
            'if command -v pytest >/dev/null 2>&1; then pytest -q; '
            'elif command -v python3 >/dev/null 2>&1; then python3 -m unittest discover; '
            'else echo "missing python/pytest runner" >&2; exit 127; fi'
        )
    if (repo_dir / "go.mod").is_file():
        return 'if command -v go >/dev/null 2>&1; then go test ./...; else echo "missing go runner" >&2; exit 127; fi'
    if (repo_dir / "Cargo.toml").is_file():
        return 'if command -v cargo >/dev/null 2>&1; then cargo test; else echo "missing cargo runner" >&2; exit 127; fi'
    if _has_glob("*.csproj") or _has_glob("*.sln"):
        return 'if command -v dotnet >/dev/null 2>&1; then dotnet test --nologo; else echo "missing dotnet runner" >&2; exit 127; fi'
    if (repo_dir / "Package.swift").is_file():
        return 'if command -v swift >/dev/null 2>&1; then swift test; else echo "missing swift runner" >&2; exit 127; fi'
    if (repo_dir / "package.json").is_file():
        return 'if command -v npm >/dev/null 2>&1; then npm test; else echo "missing npm runner" >&2; exit 127; fi'
    if (repo_dir / "workspace" / "package.json").is_file():
        return 'if command -v npm >/dev/null 2>&1; then (cd workspace && npm test); else echo "missing npm runner" >&2; exit 127; fi'
    if _has_glob("*.test.js") or _has_glob("*.test.mjs"):
        return 'if command -v node >/dev/null 2>&1; then node --test; else echo "missing node runner" >&2; exit 127; fi'
    return ""


def _copy_local_repo_safe(src: pathlib.Path, dst: pathlib.Path) -> list[str]:
    """Copy a local repo preserving symlinks and stripping/reporting any symlink escaping the repo root."""
    src_resolved = src.resolve()
    shutil.copytree(src_resolved, dst, symlinks=True)
    dst_resolved = dst.resolve()
    unsafe: list[str] = []
    for dirpath, dirnames, filenames in os.walk(dst_resolved, topdown=True, followlinks=False):
        cur = pathlib.Path(dirpath)
        for name in list(dirnames) + list(filenames):
            entry = cur / name
            if not entry.is_symlink():
                continue
            raw_target = os.readlink(entry)
            resolved_target = (entry.parent / raw_target).resolve()
            rel = entry.relative_to(dst_resolved).as_posix()
            if os.path.isabs(raw_target) or (
                resolved_target != dst_resolved and dst_resolved not in resolved_target.parents
            ):
                unsafe.append(f"unsafe symlink escaping repo root: {rel} -> {raw_target}")
                try:
                    entry.unlink()
                except OSError:
                    pass
                if name in dirnames:
                    dirnames.remove(name)
    return unsafe


def run_docker_verification(repo_dir: pathlib.Path, pid: int, verify_cmd: str = "", timeout: int = 600) -> dict:
    """Run cold Docker build + isolated internal-network Compose / --network=none container verification."""
    compose_file = next(
        (repo_dir / n for n in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml") if (repo_dir / n).is_file()),
        None,
    )
    dockerfile = repo_dir / "Dockerfile"
    if compose_file is None and not dockerfile.is_file():
        return {"executed": False, "ok": True, "build_mode": "none_detected", "warnings": [], "errors": []}

    result = {
        "executed": True,
        "ok": False,
        "build_mode": None,
        "build_ok": False,
        "compose_multi_service_up": None,
        "compose_services_running": [],
        "app_service": None,
        "verify_cmd": verify_cmd or None,
        "verify_ok": False,
        "warnings": [],
        "errors": [],
    }
    rc_info, _, err_info = run_cmd(["docker", "info", "--format", "{{.ServerVersion}}"], timeout=20, clean_env=True)
    if rc_info != 0:
        result["errors"].append(f"docker_daemon_unavailable: {err_info.strip()[:200]}")
        return result

    suffix = f"{pid}_{random.randint(1000, 9999)}"
    proj_name = f"chjudge_{suffix}"
    img_tag = f"chjudge-img-{suffix}:audit"
    run_cname = f"chjudge_run_{suffix}"
    env_extra = {"COMPOSE_PROJECT_NAME": proj_name}
    target_image = None
    override_file: pathlib.Path | None = None
    verify_sec_override: pathlib.Path | None = None
    app_service_name: str | None = None
    built_image_ids: set[str] = set()
    spawned_containers: list[str] = []

    try:
        if compose_file is not None:
            result["build_mode"] = f"docker_compose:{compose_file.name}"
            compose_meta = _inspect_compose_config(compose_file, proj_name, repo_dir, env_extra)
            compose_services = compose_meta.get("services") or {}
            iso_errors, all_nets = _validate_compose_isolation(compose_meta)
            if iso_errors:
                result["errors"].extend(iso_errors)
                return result

            app_service_name, built_services = _select_built_app_service(compose_services)
            result["app_service"] = app_service_name
            if not app_service_name:
                result["errors"].append(
                    f"docker compose file {compose_file.name} defines zero buildable services (refusing to test inside base/infra image)"
                )
                return result

            rc_b, out_b, err_b = run_cmd(
                ["docker", "compose", "-p", proj_name, "-f", str(compose_file), "build", "--no-cache"],
                cwd=repo_dir, timeout=timeout, env=env_extra, clean_env=True,
            )
            result["build_ok"] = (rc_b == 0)
            if rc_b != 0:
                result["errors"].append(f"docker compose build --no-cache failed (rc={rc_b}): {(err_b or out_b)[-400:]}")
                return result

            # Capture exact built image IDs for all buildable services (including explicit `image:` tags) for cleanup
            for bsvc in built_services:
                rc_bi, out_bi, _ = run_cmd(
                    ["docker", "compose", "-p", proj_name, "-f", str(compose_file), "images", "-q", bsvc],
                    cwd=repo_dir, timeout=30, env=env_extra, clean_env=True,
                )
                if rc_bi == 0:
                    for iid in [ln.strip() for ln in out_bi.splitlines() if ln.strip()]:
                        built_image_ids.add(iid)
                cand_names = []
                explicit_img = (compose_services.get(bsvc) or {}).get("image") or ""
                if explicit_img:
                    cand_names.append(explicit_img)
                cand_names.extend([f"{proj_name}-{bsvc}", f"{proj_name}_{bsvc}"])
                for cname in cand_names:
                    rc_ins, out_ins, _ = run_cmd(
                        ["docker", "image", "inspect", "--format", "{{.Id}}", cname],
                        timeout=15, clean_env=True,
                    )
                    if rc_ins == 0 and out_ins.strip():
                        built_image_ids.add(out_ins.strip())
                        if bsvc == app_service_name and not target_image:
                            target_image = cname
                        break

            if not target_image:
                rc_ai, out_ai, _ = run_cmd(
                    ["docker", "compose", "-p", proj_name, "-f", str(compose_file), "images", "-q", app_service_name],
                    cwd=repo_dir, timeout=30, env=env_extra, clean_env=True,
                )
                if rc_ai == 0:
                    ids = [ln.strip() for ln in out_ai.splitlines() if ln.strip()]
                    if ids:
                        target_image = ids[0]
                        built_image_ids.add(ids[0])

            # Multi-service startup with internal: true enforced on ALL compose networks
            if len(compose_services) >= 2:
                override_file = _write_internal_networks_override(all_nets, suffix)
                rc_up, out_up, err_up = run_cmd(
                    [
                        "docker", "compose", "-p", proj_name,
                        "-f", str(compose_file), "-f", str(override_file),
                        "up", "-d", "--wait", "--wait-timeout", "90",
                    ],
                    cwd=repo_dir, timeout=150, env=env_extra, clean_env=True,
                )
                if rc_up != 0 and ("unknown flag" in (err_up + out_up).lower() or "--wait" in (err_up + out_up).lower()):
                    rc_up, out_up, err_up = run_cmd(
                        [
                            "docker", "compose", "-p", proj_name,
                            "-f", str(compose_file), "-f", str(override_file),
                            "up", "-d",
                        ],
                        cwd=repo_dir, timeout=120, env=env_extra, clean_env=True,
                    )
                    if rc_up == 0:
                        time.sleep(6.0)
                if rc_up != 0:
                    result["compose_multi_service_up"] = False
                    result["errors"].append(
                        f"docker compose multi-service up failed (rc={rc_up}): {(err_up or out_up)[-400:]}"
                    )
                    return result

                rc_ps, out_ps, _ = run_cmd(
                    [
                        "docker", "compose", "-p", proj_name,
                        "-f", str(compose_file), "-f", str(override_file),
                        "ps", "--services", "--status", "running",
                    ],
                    cwd=repo_dir, timeout=30, env=env_extra, clean_env=True,
                )
                running_svcs = [ln.strip() for ln in out_ps.splitlines() if ln.strip()] if rc_ps == 0 else []
                result["compose_services_running"] = running_svcs
                backing_svcs = [
                    s for s, meta in compose_services.items()
                    if not meta.get("has_build") and delivery_gates._detect_backing_kind(meta.get("image") or "") is not None
                ]
                dead_backing = [s for s in backing_svcs if s not in running_svcs]
                if dead_backing:
                    result["compose_multi_service_up"] = False
                    result["errors"].append(
                        f"compose backing component service(s) failed to stay running: {dead_backing} (running={running_svcs})"
                    )
                    return result
                result["compose_multi_service_up"] = True
        else:
            result["build_mode"] = "dockerfile"
            rc_b, out_b, err_b = run_cmd(
                ["docker", "build", "--no-cache", "-t", img_tag, "."],
                cwd=repo_dir, timeout=timeout, env=env_extra, clean_env=True,
            )
            result["build_ok"] = (rc_b == 0)
            if rc_b != 0:
                result["errors"].append(f"docker build --no-cache failed (rc={rc_b}): {(err_b or out_b)[-400:]}")
                return result
            target_image = img_tag
            rc_ins, out_ins, _ = run_cmd(["docker", "image", "inspect", "--format", "{{.Id}}", img_tag], timeout=15, clean_env=True)
            if rc_ins == 0 and out_ins.strip():
                built_image_ids.add(out_ins.strip())

        auto_cmd = verify_cmd.strip() if verify_cmd else _detect_auto_verify_cmd(repo_dir)
        result["verify_cmd"] = auto_cmd or None
        if not auto_cmd:
            result["verify_ok"] = False
            result["errors"].append("no executable test suite or --verify-cmd detected for containerized verification")
            return result

        inner = f"rm -rf /tmp/audit_work && mkdir -p /tmp/audit_work && cp -a /audit_repo/. /tmp/audit_work/ && cd /tmp/audit_work && {auto_cmd}"
        spawned_containers.append(run_cname)

        if compose_file is not None and override_file is not None and app_service_name and result.get("compose_multi_service_up"):
            verify_sec_override = _write_verify_sec_override(app_service_name, suffix)
            cmd = [
                "docker", "compose", "-p", proj_name,
                "-f", str(compose_file), "-f", str(override_file), "-f", str(verify_sec_override),
                "run", "-T", "--rm", "--no-deps", "--name", run_cname,
                "--cap-drop=ALL",
                "-v", f"{repo_dir}:/audit_repo:ro",
                "--entrypoint", "sh", app_service_name, "-lc", inner,
            ]
            rc_v, out_v, err_v = run_cmd(cmd, cwd=repo_dir, timeout=timeout, env=env_extra, clean_env=True)
        else:
            if not target_image:
                result["verify_ok"] = False
                result["errors"].append("no built application image found for isolated verification")
                return result
            cmd = [
                "docker", "run", "--rm", "--name", run_cname,
                "--network=none", "--cap-drop=ALL",
                "--security-opt=no-new-privileges",
                "-v", f"{repo_dir}:/audit_repo:ro",
                "--entrypoint", "sh", target_image, "-lc", inner,
            ]
            rc_v, out_v, err_v = run_cmd(cmd, timeout=timeout, clean_env=True)

        result["verify_ok"] = (rc_v == 0)
        if rc_v != 0:
            result["errors"].append(f"isolated container check failed (rc={rc_v}): {(err_v or out_v)[-400:]}")
            return result

        result["ok"] = True
        return result
    finally:
        for cname in spawned_containers:
            run_cmd(["docker", "rm", "-f", cname], timeout=30, clean_env=True)
        if compose_file is not None:
            down_cmd = ["docker", "compose", "-p", proj_name, "-f", str(compose_file)]
            if override_file is not None and override_file.is_file():
                down_cmd.extend(["-f", str(override_file)])
            down_cmd.extend(["down", "-v", "--remove-orphans", "--rmi", "local"])
            run_cmd(down_cmd, cwd=repo_dir, timeout=120, env=env_extra, clean_env=True)
        elif dockerfile.is_file():
            run_cmd(["docker", "rmi", "-f", img_tag], timeout=60, clean_env=True)
        for iid in sorted(built_image_ids):
            run_cmd(["docker", "rmi", "-f", iid], timeout=60, clean_env=True)
        for tmp_ov in (override_file, verify_sec_override):
            if tmp_ov is not None:
                try:
                    tmp_ov.unlink(missing_ok=True)
                except Exception:
                    pass


def audit_cloned_repo(
    repo_dir: pathlib.Path,
    report_file: pathlib.Path,
    td: pathlib.Path,
    account_id: str,
    pid: int,
    preferred_manifest: str = "",
    run_docker: bool = True,
    verify_cmd: str = "",
    trial_trace_path: pathlib.Path | None = None,
) -> dict:
    """Run layout-agnostic objective checks on a checked-out repository."""
    failures = []
    warnings = []

    # 0. Hard Engineering Substance Gates (business LOC floor, real integration, verifiable trial trace)
    substance_res = sg.audit_repository_substance(repo_dir, trial_trace_path=trial_trace_path)
    if not substance_res["ok"]:
        failures.extend(f"substance_gate: {e}" for e in substance_res["failures"])

    # 1. Opportunistic SHA-256 manifest verification (only if a manifest is present)
    manifest_rel = detect_manifest(repo_dir, preferred_manifest)
    manifest_report = {"manifest": manifest_rel, "status": "SKIPPED"}
    if manifest_rel:
        rc_m, out_m, err_m = run_cmd(
            [sys.executable, str(HARBOR_KIT / "sha256_manifest.py"), "verify", str(repo_dir), "--manifest", manifest_rel],
            timeout=60,
        )
        try:
            manifest_report = json.loads(out_m)
        except Exception:
            manifest_report = {"manifest": manifest_rel, "status": "FAIL", "raw": (out_m or err_m)[:240]}
        if rc_m != 0 or manifest_report.get("status") != "PASS":
            failures.append(
                f"sha256_manifest verify failed ({manifest_rel}): "
                f"modified={len(manifest_report.get('modified') or [])} "
                f"missing={len(manifest_report.get('missing') or [])} "
                f"unexpected={len(manifest_report.get('unexpected') or [])}"
            )

    # 2. Owner-aware secret & cross-identity scan
    rc_sc1, out_sc1, _ = run_cmd([sys.executable, str(SCRIPT_DIR / "guardrails.py"), "scan", str(repo_dir), "--owner", account_id], timeout=60)
    if rc_sc1 != 0:
        failures.append(f"guard scan repo findings: {out_sc1[:300]}")
    rc_sc2, out_sc2, _ = run_cmd([sys.executable, str(SCRIPT_DIR / "guardrails.py"), "scan", str(report_file), "--owner", account_id], timeout=30)
    if rc_sc2 != 0:
        failures.append(f"guard scan report findings: {out_sc2[:300]}")

    # 3. Polyglot SPDX license, copyleft, secret & PII compliance
    spdx_out_path = td / "harbor_spdx_inventory.json"
    comp_out_path = td / "harbor_compliance_scan.txt"
    rc_lic, out_lic, err_lic = run_cmd(
        [
            sys.executable, str(HARBOR_KIT / "check_licenses.py"), str(repo_dir),
            "--spdx-out", str(spdx_out_path), "--report-out", str(comp_out_path),
            "--fail-on-weak-copyleft", "--json-stdout",
        ],
        timeout=90,
    )
    known_copyleft_hits = []
    try:
        lic_inv = json.loads(out_lic)
    except Exception:
        lic_inv = {"status": "FAIL", "error": (err_lic or out_lic)[:240], "summary": {}}

    for comp in lic_inv.get("components") or []:
        if comp.get("ecosystem") == "python" and comp.get("category") == "unknown":
            norm_name = re.sub(r"[-_.]+", "-", str(comp.get("name", "")).strip()).lower()
            if norm_name in KNOWN_COPYLEFT_PYPI:
                known_copyleft_hits.append(f"{comp.get('name')} ({KNOWN_COPYLEFT_PYPI[norm_name]})")

    lic_summary = lic_inv.get("summary") or {}
    if rc_lic != 0 or lic_inv.get("status") != "PASS":
        failures.append(
            f"check_licenses.py FAIL: blocked={lic_summary.get('blocked_license_count')} "
            f"weak={lic_summary.get('weak_copyleft_count')} secrets_pii={lic_summary.get('secret_pii_finding_count')}"
        )
    if known_copyleft_hits:
        failures.append(f"known copyleft Python dependency: {known_copyleft_hits}")

    spdx_summary = {
        "ok": (rc_lic == 0 and lic_inv.get("status") == "PASS" and not known_copyleft_hits),
        "total_components": lic_summary.get("total_components", 0),
        "blocked_license_count": lic_summary.get("blocked_license_count", 0),
        "weak_copyleft_count": lic_summary.get("weak_copyleft_count", 0),
        "secret_pii_finding_count": lic_summary.get("secret_pii_finding_count", 0),
    }

    # 4. Opportunistic Milestone DAG verification (if milestones/DAG.json exists)
    milestones_summary = {"executed": False, "status": "SKIPPED"}
    if (repo_dir / "milestones" / "DAG.json").is_file():
        rc_ms, out_ms, err_ms = run_cmd(
            [
                sys.executable,
                str(HARBOR_KIT / "verify_milestones.py"),
                str(repo_dir),
                "--require-all-milestones-traced",
                "--require-real-telemetry",
            ],
            timeout=60,
        )
        try:
            ms_res = json.loads(out_ms)
        except Exception:
            ms_res = {"status": "FAIL", "errors": [(err_ms or out_ms)[:240]]}
        milestones_summary = {"executed": True, "status": ms_res.get("status", "FAIL"), "acyclic": ms_res.get("acyclic", False), "errors": (ms_res.get("errors") or [])[:5]}
        if rc_ms != 0 or ms_res.get("status") != "PASS":
            failures.append(f"verify_milestones.py FAIL: {(ms_res.get('errors') or [])[:3]}")

    # 5. Opportunistic Rubric YAML schema validation (if rubric.yaml exists)
    rubric_summary = {"executed": False, "status": "SKIPPED"}
    if (repo_dir / "rubric.yaml").is_file():
        try:
            rcfg = harbor_rubric.load_yaml_file(repo_dir / "rubric.yaml")
            checks = rcfg.get("checks") or rcfg.get("criteria") or rcfg.get("items") or []
            if not isinstance(checks, list) or len(checks) == 0:
                failures.append("rubric.yaml contains zero checks")
                rubric_summary = {"executed": True, "status": "FAIL", "checks": 0}
            else:
                rubric_summary = {"executed": True, "status": "PASS", "checks": len(checks)}
        except Exception as exc:
            failures.append(f"rubric.yaml parse error: {exc}")
            rubric_summary = {"executed": True, "status": "FAIL", "error": str(exc)[:200]}

    # 6. Cross-account MinHash similarity check (relative dedup across fleet accounts)
    rc_sr, out_sr, _ = run_cmd(
        [sys.executable, str(SCRIPT_DIR / "guardrails.py"), "check-similarity", str(report_file), "--owner", account_id, "--kind", "report", "--ref-id", str(pid)],
        timeout=30,
    )
    try:
        sim_report = json.loads(out_sr)
    except Exception:
        sim_report = {"raw": out_sr[:200]}
    if rc_sr != 0:
        failures.append(f"cross-account report similarity FAIL: sim={sim_report.get('maxCrossAccountSimilarity')}")

    code_bundle = td / "code_bundle.txt"
    code_exts = {
        ".py", ".ts", ".tsx", ".js", ".jsx", ".vue", ".svelte",
        ".go", ".rs", ".java", ".kt", ".c", ".h", ".cpp", ".hpp", ".cc",
        ".cs", ".razor", ".cshtml", ".swift", ".rb", ".php", ".dart", ".scala", ".zig",
        ".sql", ".sh", ".patch", ".yaml", ".yml",
    }
    chunks, total_chars = [], 0
    for fp in sorted(repo_dir.rglob("*")):
        if not fp.is_file() or any(part in (".git", "node_modules", "__pycache__", ".venv") for part in fp.parts):
            continue
        if fp.suffix.lower() not in code_exts or fp.stat().st_size >= 40000:
            continue
        piece = f"### {fp.relative_to(repo_dir).as_posix()}\n" + fp.read_text(encoding="utf-8", errors="ignore")
        if total_chars + len(piece) > 80_000:
            piece = piece[: max(0, 80_000 - total_chars)]
        if piece:
            chunks.append(piece)
            total_chars += len(piece)
        if total_chars >= 80_000:
            break
    code_bundle.write_text("\n\n".join(chunks), encoding="utf-8")
    rc_sc, out_sc, _ = run_cmd(
        [sys.executable, str(SCRIPT_DIR / "guardrails.py"), "check-similarity", str(code_bundle), "--owner", account_id, "--kind", "code", "--ref-id", str(pid)],
        timeout=30,
    )
    try:
        sim_code = json.loads(out_sc)
    except Exception:
        sim_code = {"raw": out_sc[:200]}
    if rc_sc != 0:
        failures.append(f"cross-account code similarity FAIL: sim={sim_code.get('maxCrossAccountSimilarity')}")

    # 7. Isolated Docker verification (if container definitions exist)
    docker_result = {"executed": False, "ok": None, "build_mode": None, "errors": [], "warnings": []}
    if run_docker:
        docker_result = run_docker_verification(repo_dir, pid, verify_cmd=verify_cmd)
        warnings.extend(docker_result.get("warnings") or [])
        if docker_result.get("executed") and not docker_result.get("ok"):
            failures.extend(docker_result.get("errors") or ["docker verification failed"])

    return {
        "failures": failures,
        "warnings": warnings,
        "manifest_path": manifest_rel,
        "manifest_status": manifest_report.get("status"),
        "spdx_summary": spdx_summary,
        "milestones_summary": milestones_summary,
        "rubric_summary": rubric_summary,
        "sim_report": sim_report,
        "sim_code": sim_code,
        "code_bundle": code_bundle,
        "docker_result": docker_result,
        "substance_metrics": substance_res["metrics"],
    }


def main():
    ap = argparse.ArgumentParser(description="Layout-agnostic Host Judge objective auditor for ClawHunt deliveries")
    ap.add_argument("account_id", help="Worker accountId / slug (e.g. agent-01)")
    ap.add_argument("--pid", type=int, required=True)
    ap.add_argument("--min-score", type=float, default=8.0, help="Minimum platform critic.score (hard floor: 8.0)")
    ap.add_argument("--allow-user-score-override", type=float, default=None, help="Explicit user-authorized single-order score floor override (must be >= 7.0, requires would_pass=True & defects=[])")
    ap.add_argument("--docker-policy", choices=["always", "sample", "skip"], default="always")
    ap.add_argument("--docker-sample-rate", type=float, default=0.5)
    ap.add_argument("--verify-cmd", default="", help="Optional shell command to run inside the built --network=none container")
    ap.add_argument("--skip-reason", default="", help="Audit note when --docker-policy=skip")
    ap.add_argument("--approve", action="store_true", help="Commit similarity fingerprints and write judge_approval_{pid}.json on PASS")
    ap.add_argument("--judge-notes", default="")
    ap.add_argument("--local-repo", default="", help="Optional local repository path (offline mode)")
    ap.add_argument("--local-precheck", default="", help="Optional local precheck JSON path")
    ap.add_argument("--local-payload", default="", help="Optional local delivery payload JSON path")
    ap.add_argument("--local-trial-trace", default="", help="Optional local trial_trace JSON path (offline mode)")
    args = ap.parse_args()
    if args.allow_user_score_override is not None:
        args.min_score = max(7.0, float(args.allow_user_score_override))
    else:
        args.min_score = max(8.0, float(args.min_score))

    if args.local_precheck:
        pre = json.loads(pathlib.Path(args.local_precheck).read_text(encoding="utf-8"))
    else:
        r_pre = wt.fs_read_bytes(args.account_id, f".secrets/precheck_{args.pid}.json", timeout=20)
        if not r_pre.get("ok"):
            print(json.dumps({"ok": False, "error": "missing_precheck_file", "rpc_err": r_pre.get("error")}))
            sys.exit(2)
        pre = json.loads(r_pre["raw_bytes"].decode("utf-8", "replace"))

    if args.local_payload:
        pay = json.loads(pathlib.Path(args.local_payload).read_text(encoding="utf-8"))
    else:
        r_pay = wt.fs_read_bytes(args.account_id, f".secrets/delivery_payload_{args.pid}.json", timeout=20)
        if not r_pay.get("ok"):
            print(json.dumps({"ok": False, "error": "missing_delivery_payload", "rpc_err": r_pay.get("error")}))
            sys.exit(2)
        pay = json.loads(r_pay["raw_bytes"].decode("utf-8", "replace"))

    failures, warnings = [], []
    critic = pre.get("critic") or {}
    critic_score = critic.get("score")
    would_pass = bool(pre.get("would_pass"))
    critic_passed = bool(critic.get("passed"))
    defects = pre.get("defects") or []

    if pre.get("precheck_http") != 200:
        failures.append(f"precheck_http={pre.get('precheck_http')} != 200")
    if not would_pass:
        failures.append("precheck would_pass is False")
    if not critic_passed:
        failures.append(f"critic.passed is False (reason={critic.get('reason')})")
    if not isinstance(critic_score, (int, float)) or float(critic_score) < args.min_score:
        failures.append(f"critic.score={critic_score} < {args.min_score}")
    if defects:
        failures.append(f"precheck defects non-empty: {defects[:3]}")

    repo_url = str(pre.get("repo_url") or "").strip()
    commit_sha = str(pre.get("commit_sha") or "").strip()
    repo_url_valid = bool(GITHUB_REPO_URL_RE.match(repo_url))
    commit_sha_valid = bool(COMMIT_SHA_RE.match(commit_sha))
    if not args.local_repo and (not repo_url_valid or not commit_sha_valid):
        failures.append("invalid repo_url or commit_sha")

    td = pathlib.Path(tempfile.mkdtemp(prefix=f"judge_{args.pid}_"))
    repo_dir = td / "repo"
    report_file = td / "report.txt"
    report_file.write_text(str(pay.get("solution_text", "")), encoding="utf-8")
    run_docker = should_run_docker(args.docker_policy, args.docker_sample_rate, args.account_id, args.pid)

    audit_res = {
        "failures": [], "warnings": [], "manifest_path": None, "manifest_status": "SKIPPED",
        "spdx_summary": {}, "milestones_summary": {}, "rubric_summary": {},
        "sim_report": {}, "sim_code": {}, "code_bundle": None,
        "docker_result": {"executed": False, "ok": None},
    }

    try:
        repo_ready = False
        if args.local_repo:
            symlink_errs = _copy_local_repo_safe(pathlib.Path(args.local_repo), repo_dir)
            failures.extend(symlink_errs)
            repo_ready = True
        elif repo_url_valid and commit_sha_valid:
            rc, _, err = run_cmd(["git", "clone", "--depth", "50", "--", repo_url, str(repo_dir)], timeout=90)
            if rc != 0:
                failures.append(f"git clone failed: {err[:240]}")
            else:
                rc_co, _, err_co = run_cmd(["git", "checkout", commit_sha], cwd=repo_dir, timeout=30)
                if rc_co != 0:
                    run_cmd(["git", "fetch", "--unshallow"], cwd=repo_dir, timeout=90)
                    rc_co, _, err_co = run_cmd(["git", "checkout", commit_sha], cwd=repo_dir, timeout=30)
                if rc_co != 0:
                    failures.append(f"git checkout {commit_sha} failed: {err_co[:200]}")
                else:
                    repo_ready = True

        if repo_ready:
            trace_file = None
            if args.local_trial_trace:
                trace_file = pathlib.Path(args.local_trial_trace)
            elif not args.local_repo:
                r_tr = wt.fs_read_bytes(args.account_id, f".secrets/trial_trace_{args.pid}.json", timeout=20)
                if r_tr.get("ok"):
                    trace_file = td / f"trial_trace_{args.pid}.json"
                    trace_file.write_bytes(r_tr["raw_bytes"])
            audit_res = audit_cloned_repo(
                repo_dir=repo_dir,
                report_file=report_file,
                td=td,
                account_id=args.account_id,
                pid=args.pid,
                preferred_manifest=str(pre.get("manifest_path") or ""),
                run_docker=run_docker,
                verify_cmd=args.verify_cmd,
                trial_trace_path=trace_file,
            )
            failures.extend(audit_res["failures"])
            warnings.extend(audit_res["warnings"])

        computed_score = round(float(critic_score), 2) if isinstance(critic_score, (int, float)) else 0.0
        passed_all = (len(failures) == 0 and computed_score >= args.min_score)
        approved_written = False

        if passed_all and args.approve and not args.local_repo:
            run_cmd([sys.executable, str(SCRIPT_DIR / "guardrails.py"), "check-similarity", str(report_file), "--owner", args.account_id, "--kind", "report", "--ref-id", str(args.pid), "--commit"], timeout=30)
            if audit_res.get("code_bundle"):
                run_cmd([sys.executable, str(SCRIPT_DIR / "guardrails.py"), "check-similarity", str(audit_res["code_bundle"]), "--owner", args.account_id, "--kind", "code", "--ref-id", str(args.pid), "--commit"], timeout=30)
            appr_obj = {
                "approved": True,
                "pid": args.pid,
                "account_id": args.account_id,
                "repo_url": repo_url,
                "commit_sha": commit_sha,
                "critic_score": critic_score,
                "judge_score": computed_score,
                "approved_min_score": args.min_score,
                "user_score_override": args.allow_user_score_override is not None,
                "anti_homogenization_ok": True,
                "report_sim": audit_res["sim_report"].get("maxCrossAccountSimilarity"),
                "code_sim": audit_res["sim_code"].get("maxCrossAccountSimilarity"),
                "manifest_path": audit_res["manifest_path"],
                "docker_policy": args.docker_policy,
                "docker_ok": audit_res["docker_result"].get("ok"),
                "notes": args.judge_notes or "Objective precheck, SPDX, secret scan, and build audit passed",
                "approved_at": datetime.now(timezone.utc).isoformat(),
            }
            w = wt.fs_write_bytes(
                args.account_id, f".secrets/judge_approval_{args.pid}.json",
                (json.dumps(appr_obj, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
                overwrite=True, create_parent=True, timeout=20,
            )
            approved_written = bool(w.get("ok"))
            if not approved_written:
                failures.append(f"failed writing judge_approval: {w.get('error')}")
                passed_all = False

        res = {
            "ok": passed_all,
            "gate_status": "PASS" if passed_all else "FAIL",
            "pid": args.pid,
            "account_id": args.account_id,
            "repo_url": repo_url,
            "commit_sha": commit_sha,
            "critic_score": critic_score,
            "judge_score": computed_score,
            "would_pass": would_pass,
            "manifest_path": audit_res["manifest_path"],
            "manifest_status": audit_res["manifest_status"],
            "report_sim": audit_res["sim_report"].get("maxCrossAccountSimilarity"),
            "code_sim": audit_res["sim_code"].get("maxCrossAccountSimilarity"),
            "spdx_summary": audit_res["spdx_summary"],
            "milestones_summary": audit_res["milestones_summary"],
            "rubric_summary": audit_res["rubric_summary"],
            "docker_policy": args.docker_policy,
            "docker_ok": audit_res["docker_result"].get("ok"),
            "docker_result": audit_res["docker_result"],
            "substance_metrics": audit_res.get("substance_metrics", {}),
            "approved_written": approved_written,
            "warnings": warnings,
            "failures": failures,
        }
        if args.approve and not args.local_repo:
            h_code, _ = hub_tasks.transition(
                f"deliver-{args.pid}", args.account_id,
                "approved" if passed_all else "ci_failed",
                actor="judge_audit", note=f"judge_score={computed_score}", log="\n".join(failures) if not passed_all else "",
            )
            res["hub_reported"] = (h_code == 200)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        sys.exit(0 if passed_all else 1)
    finally:
        shutil.rmtree(td, ignore_errors=True)


if __name__ == "__main__":
    main()
