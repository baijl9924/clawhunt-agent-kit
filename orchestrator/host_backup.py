#!/usr/bin/env python3
"""Secret-safe host configuration, state, and BotArk backup tool with rolling retention."""
import argparse
import json
import os
import pathlib
import sys
import tarfile
from datetime import datetime, timezone

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = SCRIPT_DIR.parent
DEFAULT_BOTARK_DIR = pathlib.Path(os.environ.get("BOTARK_HUB_DIR", "/root/botark-hub"))
DEFAULT_BACKUP_DIR = DEFAULT_BOTARK_DIR / "backups"

EXCLUDED_DIR_NAMES = {
    "Cache",
    "Code Cache",
    "GPUCache",
    "GPUPersistentCache",
    "GrShaderCache",
    "ShaderCache",
    "GraphiteDawnCache",
    "DawnWebGPUCache",
    "DawnGraphiteCache",
    "CacheStorage",
    "Crash Reports",
    "Crashpad",
    "__pycache__",
    ".git",
    "node_modules",
}


def _tar_filter(ti: tarfile.TarInfo):
    parts = pathlib.PurePosixPath(ti.name).parts
    if any(p in EXCLUDED_DIR_NAMES for p in parts):
        return None
    if ti.name.endswith(".log") and ti.size > 5 * 1024 * 1024:
        return None
    return ti


def _add_if_exists(tf: tarfile.TarFile, path: pathlib.Path, arcname: str, added: list, errors: list):
    if not path.exists():
        return
    try:
        tf.add(str(path), arcname=arcname, filter=_tar_filter)
        added.append(arcname)
    except Exception as e:
        errors.append({"path": str(path), "arcname": arcname, "error": str(e)})


def main():
    ap = argparse.ArgumentParser(description="Create rolling 0600 backups of ClawHunt kit and BotArk state")
    ap.add_argument("--backup-dir", default=str(DEFAULT_BACKUP_DIR))
    ap.add_argument("--keep", type=int, default=7, help="Number of host-backup-*.tar.gz archives to retain")
    args = ap.parse_args()

    backup_dir = pathlib.Path(args.backup_dir).expanduser()
    backup_dir.mkdir(parents=True, exist_ok=True)

    now = datetime.now(timezone.utc)
    stamp = now.strftime("%Y%m%d-%H%M%S")
    archive_path = backup_dir / f"host-backup-{stamp}.tar.gz"
    tmp_path = archive_path.with_suffix(".gz.tmp")

    added = []
    errors = []
    old_umask = os.umask(0o077)
    try:
        fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as raw_f:
            with tarfile.open(fileobj=raw_f, mode="w:gz") as tf:
                for rel in (".env", "config", "secrets", "state"):
                    _add_if_exists(tf, PROJECT_ROOT / rel, f"clawhunt-agent-kit/{rel}", added, errors)
                ws_root = PROJECT_ROOT / "workspaces"
                if ws_root.is_dir():
                    for ws in sorted(ws_root.iterdir()):
                        sec = ws / ".secrets"
                        if sec.is_dir():
                            _add_if_exists(tf, sec, f"clawhunt-agent-kit/workspaces/{ws.name}/.secrets", added, errors)
                if DEFAULT_BOTARK_DIR.is_dir():
                    for rel in (".env", "docker-compose.yml", "entrypoint.sh", "data/config"):
                        _add_if_exists(tf, DEFAULT_BOTARK_DIR / rel, f"botark-hub/{rel}", added, errors)
            raw_f.flush()
            os.fsync(raw_f.fileno())
        os.chmod(tmp_path, 0o600)
        os.replace(str(tmp_path), str(archive_path))
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    finally:
        os.umask(old_umask)

    existing = sorted(backup_dir.glob("host-backup-*.tar.gz"))
    pruned = []
    if args.keep > 0 and len(existing) > args.keep:
        for old in existing[: len(existing) - args.keep]:
            try:
                old.unlink()
                pruned.append(old.name)
            except Exception:
                pass

    size_mb = round(archive_path.stat().st_size / (1024 * 1024), 2)
    ok = len(errors) == 0
    print(json.dumps({
        "ok": ok,
        "ts_utc": now.isoformat(),
        "archive": str(archive_path),
        "size_mb": size_mb,
        "sections": len(added),
        "errors": errors,
        "retained": min(len(existing), args.keep) if args.keep > 0 else len(existing),
        "pruned_count": len(pruned),
    }, ensure_ascii=False))
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
