#!/usr/bin/env python3
"""Style-neutral safety & coordination guardrails:
  - Atomic claim locks (`claim` / `release` / `list`)
  - Proxy environment isolation check (`check-env`)
  - Owner-aware secret & sibling-identity leak scan (`scan`, including `.git/config`)
  - Platform API schema + safety + cross-account MinHash dedup (`check-bid`, `check-similarity`)
  - Fleet stagger pacing (`check-stagger`)

Intentionally imposes ZERO stylistic, formatting, typography, section-layout, or prose rules.
"""
import argparse
import fcntl
import hashlib
import json
import os
import pathlib
import random
import re
import sys
import time
import urllib.parse
import urllib.request

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
import common

GENERIC_SECRET_PATTERNS = [
    ("github_pat", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("github_fine_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("api_secret_key", re.compile(r"\b(?:cph_[A-Za-z0-9_-]{16,}|oc_sk_[A-Za-z0-9_-]{16,}|sk-(?:proj|ant|live)-[A-Za-z0-9_-]{16,}|sk_live_[A-Za-z0-9_-]{16,})\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("private_key", re.compile(r"-----BEGIN (?:(?:OPENSSH|RSA|EC|DSA|ENCRYPTED)\s+)?PRIVATE KEY-----|-----BEGIN (?:OPENSSH|RSA|EC|DSA|ENCRYPTED|PRIVATE) KEY-----")),
    ("bearer_token", re.compile(r"\bBearer\s+(?!(?:your[_-]|example|placeholder|dummy|fake[_-]|sample|changeme|redacted|<|\{|\$))[A-Za-z0-9._~+/=-]{20,}\b")),
    ("adopt_url_leak", re.compile(r"(?:https?://)?clawhunt\.store/[^\s\"']*adopt[^\s\"']*", re.I)),
]

# Platform API maximum field caps (only upper bounds enforced by the API, no style minimums)
API_FIELD_CAPS = {
    "message": 2000,
    "proposal": 10000,
}
SCOPE_API_CAPS = {
    "deliverables": 1500,
    "format": 300,
    "exclusions": 1000,
    "materials": 1000,
    "timeline": 300,
    "evidence": 1000,
}


def mirror_to_shared_hub(cfg, action: str, task_id: str, owner: str = "", status: str = "", ttl_min: int = 90, note: str = "", force: bool = False):
    """Best-effort non-blocking mirror to Shared-Hub so claims & SSE stay visible on dashboard."""
    if os.environ.get("GUARDRAILS_MIRROR_SHARED_HUB", "1").strip() in ("0", "false", "no"):
        return False
    state_str = str(cfg.get("state_file") or "")
    if state_str.startswith("/tmp/") and not os.environ.get("SHARED_HUB_URL"):
        return False
    base, token = common.shared_hub_config()
    if not token:
        return False

    def _req(method: str, path: str, body=None):
        headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
        data = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body).encode("utf-8")
        req = urllib.request.Request(f"{base}{path}", data=data, headers=headers, method=method)
        with urllib.request.urlopen(req, timeout=3) as resp:
            resp.read()

    try:
        if action == "claim":
            _req("POST", "/claims", {
                "task_id": task_id,
                "agent": owner,
                "title": note or f"ClawHunt {task_id}",
                "group": "fleet",
                "ttl_minutes": max(5, min(1440, int(ttl_min))),
                "force": bool(force),
            })
        elif action == "release":
            if status == "submitted":
                _req("POST", "/claims/done", {
                    "task_id": task_id,
                    "agent": owner or "clawhunt-host",
                    "result": note or "submitted",
                    "group": "fleet",
                    "allow_unclaimed": True,
                })
            else:
                q = urllib.parse.urlencode({"task_id": task_id})
                _req("DELETE", f"/claims?{q}")
        _req("POST", "/api/clawhunt/notify", {
            "event": f"claim_{action}",
            "task_id": task_id,
            "owner": owner,
            "status": status or ("active" if action == "claim" else "released"),
            "note": note,
            "actor": "clawhunt-guard",
        })
        return True
    except Exception:
        return False


def load_config(config_path: str | None = None) -> dict:
    path = common.resolve_project_path(config_path) if config_path else common.default_guardrails_config()
    cfg = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
    state_file = common.resolve_project_path(os.environ.get("GUARDRAILS_STATE_FILE") or cfg.get("stateFile") or (common.STATE_DIR / "task-claims.json"))
    profiles_file = common.resolve_project_path(os.environ.get("GUARDRAILS_PROFILES_FILE") or cfg.get("profilesFile") or (common.STATE_DIR / "account-profiles.json"))
    fingerprints_file = common.resolve_project_path(os.environ.get("GUARDRAILS_FINGERPRINTS_FILE") or cfg.get("fingerprintsFile") or (common.STATE_DIR / "bid-fingerprints.json"))
    pacing_file = common.resolve_project_path(os.environ.get("GUARDRAILS_PACING_FILE") or cfg.get("pacingFile") or (common.STATE_DIR / "dispatch-pacing.json"))
    board_file = common.resolve_project_path(os.environ.get("GUARDRAILS_BOARD_FILE") or cfg.get("boardFile") or common.default_board_file())
    fleet_file = common.resolve_project_path(os.environ.get("GUARDRAILS_FLEET_FILE") or cfg.get("fleetFile") or common.default_fleet_file())

    env_hosts = [h.strip() for h in os.environ.get("GUARDRAILS_FORBIDDEN_HOSTS", "").split(",") if h.strip()]
    forbidden_hosts = env_hosts or cfg.get("forbiddenHosts", [])
    port_prefixes = cfg.get("forbiddenProxyPortPrefixes", [])
    extra_patterns = [
        (item["name"], re.compile(item["regex"], re.I))
        for item in cfg.get("extraScanPatterns", [])
        if isinstance(item, dict) and item.get("name") and item.get("regex")
    ]
    id_tokens = [str(t).strip() for t in (cfg.get("forbiddenIdentityTokens") or []) if len(str(t).strip()) >= 4]
    identity_groups = [g for g in (cfg.get("identityGroups") or []) if isinstance(g, list)]

    return {
        "state_file": state_file,
        "profiles_file": profiles_file,
        "fingerprints_file": fingerprints_file,
        "pacing_file": pacing_file,
        "board_file": board_file,
        "fleet_file": fleet_file,
        "forbidden_hosts": forbidden_hosts,
        "port_prefixes": port_prefixes,
        "max_similarity": float(cfg.get("maxCrossAccountSimilarity", 0.35)),
        "shingle_cap": int(cfg.get("shingleCap", 600)),
        "max_per_kind": int(cfg.get("maxFingerprintsPerKind", 2000)),
        "min_global_gap_sec": int(cfg.get("minGlobalDispatchGapSec", 12)),
        "min_owner_gap_sec": int(cfg.get("minOwnerDispatchGapSec", 30)),
        "forbidden_identity_tokens": sorted(set(id_tokens)),
        "identity_groups": identity_groups,
        "patterns": GENERIC_SECRET_PATTERNS + extra_patterns,
    }


def with_locked_json(state_file: pathlib.Path, default_factory, fn):
    """Atomic JSON read-modify-write guarded by a sidecar `.lock` file + temp + fsync + os.replace (0600)."""
    state_file.parent.mkdir(parents=True, exist_ok=True)
    lock_file = state_file.parent / f"{state_file.name}.lock"
    lock_fd = os.open(str(lock_file), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        lf = os.fdopen(lock_fd, "r+", encoding="utf-8")
    except BaseException:
        os.close(lock_fd)
        raise
    with lf:
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        if state_file.is_file():
            raw = state_file.read_text(encoding="utf-8").strip()
            data = json.loads(raw) if raw else default_factory()
        else:
            data = default_factory()
        now = int(time.time())
        result = fn(data, now)
        payload = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
        tmp_file = state_file.parent / f".{state_file.name}.{os.getpid()}.{random.randint(1000, 9999)}.tmp"
        tfd = os.open(str(tmp_file), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(tfd, "w", encoding="utf-8") as tf:
                tf.write(payload)
                tf.flush()
                os.fsync(tf.fileno())
            os.replace(str(tmp_file), str(state_file))
            try:
                os.chmod(state_file, 0o600)
            except OSError:
                pass
        except BaseException:
            try:
                tmp_file.unlink(missing_ok=True)
            except OSError:
                pass
            raise
        return result


def normalize_for_similarity(text: str) -> str:
    s = re.sub(r"「[^」]{1,120}」", " ", text)
    s = re.sub(r"\$\d+(?:\.\d{1,2})?", " $AMT ", s)
    s = re.sub(r"\b\d+h\b", " NH ", s)
    s = s.lower()
    s = re.sub(r"[^a-z0-9\u4e00-\u9fff]+", " ", s)
    return re.sub(r"\s+", " ", s).strip()


def build_shingles(text: str, k_words: int = 4, k_chars: int = 6, max_shingles: int = 600):
    """Build stride-1 character + word bottom-k MinHash sketch (immune to 1-char parity shifts)."""
    norm = normalize_for_similarity(text)
    tokens = norm.split()
    shingles = set()
    if len(tokens) >= k_words:
        for i in range(len(tokens) - k_words + 1):
            shingles.add("w:" + " ".join(tokens[i : i + k_words]))
    compact = re.sub(r"\s+", "", norm)
    if len(compact) >= k_chars:
        for i in range(0, len(compact) - k_chars + 1):
            shingles.add("c:" + compact[i : i + k_chars])
    hashed = sorted({hashlib.sha1(s.encode("utf-8")).hexdigest()[:10] for s in shingles})[:max_shingles]
    opening = hashlib.sha1(norm[:100].encode("utf-8")).hexdigest()[:16] if norm else ""
    return hashed, opening


def build_opening_shingles(text: str, k_words: int = 3, k_chars: int = 5, max_shingles: int = 64) -> list[str]:
    """Build stride-1 shingles over the first sentence / opening clause for fuzzy opening dedup."""
    raw = (text or "").strip()
    if not raw:
        return []
    first_chunk = re.split(r"(?:[.!?。！？](?:\s|$)|\n+)", raw, maxsplit=1)[0].strip()
    norm_first = normalize_for_similarity(first_chunk)
    norm_all = normalize_for_similarity(raw)
    opening_text = norm_first if 20 <= len(norm_first) <= 180 else norm_all[:140]
    if not opening_text:
        return []
    shingles = set()
    tokens = opening_text.split()
    if len(tokens) >= k_words:
        for i in range(len(tokens) - k_words + 1):
            shingles.add("ow:" + " ".join(tokens[i : i + k_words]))
    compact = re.sub(r"\s+", "", opening_text)
    if len(compact) >= k_chars:
        for i in range(0, len(compact) - k_chars + 1):
            shingles.add("oc:" + compact[i : i + k_chars])
    return sorted({hashlib.sha1(s.encode("utf-8")).hexdigest()[:10] for s in shingles})[:max_shingles]


def jaccard(a_list, b_list, cap: int = 600) -> float:
    """Bottom-k MinHash Jaccard estimator symmetric across truncated and untruncated sketches."""
    a_sorted = sorted(set(a_list))[:cap] if a_list else []
    b_sorted = sorted(set(b_list))[:cap] if b_list else []
    if not a_sorted or not b_sorted:
        return 0.0
    sa, sb = set(a_sorted), set(b_sorted)
    if len(a_sorted) < cap and len(b_sorted) < cap:
        return len(sa & sb) / float(len(sa | sb))
    cutoffs = []
    if len(a_sorted) >= cap:
        cutoffs.append(a_sorted[-1])
    if len(b_sorted) >= cap:
        cutoffs.append(b_sorted[-1])
    cutoff = min(cutoffs)
    sa_c = {h for h in sa if h <= cutoff}
    sb_c = {h for h in sb if h <= cutoff}
    union_c = sa_c | sb_c
    return (len(sa_c & sb_c) / float(len(union_c))) if union_c else 0.0


def build_sibling_identity_patterns(cfg, owner: str = ""):
    """Build owner-aware regexes for OTHER fleet accounts' slugs, names, and GitHub handles,
    plus owner-filtered forbiddenIdentityTokens."""
    owner_low = (owner or "").strip().lower()
    groups = []

    def _add_group(tokens):
        cleaned = {str(t).strip().lower() for t in tokens if isinstance(t, str) and len(str(t).strip()) >= 5}
        if not cleaned:
            return
        matched = [g for g in groups if g & cleaned]
        if matched:
            merged = set(cleaned)
            for g in matched:
                merged |= g
                groups.remove(g)
            groups.append(merged)
        else:
            groups.append(cleaned)

    for g in cfg.get("identity_groups") or []:
        _add_group(g)

    board_file = cfg.get("board_file")
    if board_file and board_file.is_file():
        try:
            board = json.loads(board_file.read_text(encoding="utf-8"))
            for o in board.get("orders", []):
                _add_group([o.get("accountId"), o.get("slug"), o.get("agent"), o.get("github_user")])
        except Exception:
            pass

    fleet_file = cfg.get("fleet_file")
    if fleet_file and fleet_file.is_file():
        try:
            fleet = json.loads(fleet_file.read_text(encoding="utf-8"))
            for a in fleet.get("agents", []):
                if isinstance(a, dict):
                    _add_group([a.get("accountId"), a.get("slug"), a.get("name"), a.get("github_user"), a.get("bot_id"), a.get("botId")])
        except Exception:
            pass

    own_tokens = {owner_low} if owner_low else set()
    other_tokens = set()
    if owner_low:
        for g in groups:
            if owner_low in g:
                own_tokens |= g
            else:
                other_tokens |= g
    else:
        for g in groups:
            other_tokens |= g

    # Owner-aware forbiddenIdentityTokens: exclude owner's own public name/handle when --owner is set
    # (never exempt internal IDs/slugs or non-owner tokens)
    exempt_own = {
        t for t in own_tokens
        if not t.startswith(("acc_", "bot_", "muse-"))
    }
    patterns = []
    cfg_id_tokens = [
        t for t in (cfg.get("forbidden_identity_tokens") or [])
        if t.lower() not in exempt_own
    ]
    if cfg_id_tokens:
        escaped_cfg = "|".join(re.escape(t) for t in sorted(set(cfg_id_tokens), key=str.lower))
        patterns.append(("cross_identity_leak", re.compile(rf"\b(?:{escaped_cfg})\b", re.I)))

    if owner_low:
        other_tokens -= own_tokens
        other_tokens = {
            t for t in other_tokens
            if len(t) >= 6 and t not in {"default", "your-github-handle-1", "your-github-handle-2"}
        }
        if other_tokens:
            escaped = "|".join(re.escape(t) for t in sorted(other_tokens))
            patterns.append(("cross_account_sibling_leak", re.compile(rf"\b(?:{escaped})\b", re.I)))
    return patterns


def load_owner_profile(profiles_file: pathlib.Path, owner: str):
    if not profiles_file.is_file():
        return None
    data = json.loads(profiles_file.read_text(encoding="utf-8"))
    return data.get("profiles", {}).get(owner)


def check_similarity_against_store(cfg, owner: str, kind: str, text: str, commit: bool = False, ref_id: str = ""):
    cap = int(cfg.get("shingle_cap", 600))
    max_per_kind = int(cfg.get("max_per_kind", 2000))
    shingles, opening = build_shingles(text, max_shingles=cap)
    opening_shingles = build_opening_shingles(text)
    max_sim = cfg["max_similarity"]

    def op(data, now):
        records = data.setdefault("records", [])
        collisions = []
        best_sim = 0.0
        best_owner = None

        for rec in records:
            if rec.get("owner") == owner or rec.get("kind") != kind:
                continue
            sim = jaccard(shingles, rec.get("shingles", []), cap=cap)
            same_open = bool(opening and rec.get("opening") and opening == rec.get("opening"))
            open_sim = (
                jaccard(opening_shingles, rec.get("openingShingles", []), cap=64)
                if (opening_shingles and rec.get("openingShingles"))
                else 0.0
            )
            similar_open = open_sim > 0.60
            if sim > best_sim:
                best_sim = sim
                best_owner = rec.get("owner")
            if sim > max_sim or same_open or similar_open:
                collisions.append({
                    "owner": rec.get("owner"),
                    "refId": rec.get("refId", ""),
                    "similarity": round(sim, 4),
                    "identicalOpening": same_open,
                    "similarOpening": similar_open,
                    "openingSimilarity": round(open_sim, 4),
                })

        ok = len(collisions) == 0
        if ok and commit:
            ref_s = str(ref_id or "")
            if ref_s:
                records = [
                    r for r in records
                    if not (r.get("owner") == owner and r.get("kind") == kind and str(r.get("refId", "")) == ref_s)
                ]
            records.append({
                "owner": owner,
                "kind": kind,
                "refId": ref_s,
                "at": now,
                "opening": opening,
                "openingShingles": opening_shingles,
                "shingles": shingles[:cap],
            })
            buckets = {}
            for r in records:
                buckets.setdefault(r.get("kind", "unknown"), []).append(r)
            trimmed = []
            for arr in buckets.values():
                trimmed.extend(arr[-max_per_kind:])
            trimmed.sort(key=lambda r: int(r.get("at", 0)))
            data["records"] = trimmed
        return ok, {
            "ok": ok,
            "code": "ok" if ok else "cross_account_duplicate",
            "owner": owner,
            "kind": kind,
            "maxCrossAccountSimilarity": round(best_sim, 4),
            "closestOtherOwner": best_owner,
            "threshold": max_sim,
            "shingleCap": cap,
            "collisions": collisions[:5],
            "committed": bool(ok and commit),
        }

    return with_locked_json(cfg["fingerprints_file"], lambda: {"records": []}, op)


def _iter_scan_files(root: pathlib.Path) -> list[pathlib.Path]:
    if root.is_file():
        return [root]
    files = [
        fp for fp in root.rglob("*")
        if fp.is_file() and not fp.is_symlink() and ".git" not in fp.parts and "node_modules" not in fp.parts
    ]
    # Explicitly include .git/config files to catch embedded PAT credentials or sibling remotes
    for git_cfg in root.rglob("config"):
        if git_cfg.is_file() and not git_cfg.is_symlink() and len(git_cfg.parts) >= 2 and git_cfg.parent.name == ".git":
            if "node_modules" not in git_cfg.parts:
                files.append(git_cfg)
    return files


def _scan_file_text(fp: pathlib.Path, scan_patterns: list, findings: list):
    try:
        sz = fp.stat().st_size
    except OSError:
        return
    if sz <= 2 * 1024 * 1024:
        try:
            text = fp.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            return
        for label, pat in scan_patterns:
            m = pat.search(text)
            if m:
                findings.append({"file": str(fp), "rule": label, "match": m.group(0)[:32] if label.startswith("cross_") else "<REDACTED>"})
        return
    # Stream-scan large non-binary files up to 20 MiB in 512 KiB overlapping chunks
    if sz > 20 * 1024 * 1024:
        return
    try:
        with open(fp, "rb") as f:
            head = f.read(4096)
            if b"\x00" in head:
                return
            f.seek(0)
            matched_rules = set()
            tail = ""
            while True:
                raw = f.read(512 * 1024)
                if not raw:
                    break
                chunk = tail + raw.decode("utf-8", errors="ignore")
                for label, pat in scan_patterns:
                    if label in matched_rules:
                        continue
                    m = pat.search(chunk)
                    if m:
                        matched_rules.add(label)
                        findings.append({"file": str(fp), "rule": label, "match": m.group(0)[:32] if label.startswith("cross_") else "<REDACTED>"})
                tail = chunk[-256:]
    except Exception:
        return


def main():
    p = argparse.ArgumentParser(description="Style-neutral ClawHunt safety, isolation, and dedup guardrails")
    p.add_argument("--config", help="Path to guardrails.json (env: GUARDRAILS_CONFIG)")
    sub = p.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("claim")
    c.add_argument("task_id")
    c.add_argument("--owner", required=True)
    c.add_argument("--ttl-min", type=int, default=90)
    c.add_argument("--note", default="")
    c.add_argument("--force", action="store_true")

    r = sub.add_parser("release")
    r.add_argument("task_id")
    r.add_argument("--status", choices=["released", "submitted", "escalated"], default="released")
    r.add_argument("--note", default="")

    sub.add_parser("list")
    sub.add_parser("check-env")

    s = sub.add_parser("scan")
    s.add_argument("path")
    s.add_argument("--owner", default="", help="AccountId/slug to enable sibling agent/GitHub cross-leak checks")

    sim = sub.add_parser("check-similarity")
    sim.add_argument("path")
    sim.add_argument("--owner", required=True)
    sim.add_argument("--kind", choices=["bid", "report", "code"], default="bid")
    sim.add_argument("--ref-id", default="")
    sim.add_argument("--commit", action="store_true")

    bid = sub.add_parser("check-bid", help="Check API schema, secret hygiene, and cross-account dedup (zero style bans)")
    bid.add_argument("path", help="JSON file containing {pid, amount, est, message, proposal, scope}")
    bid.add_argument("--owner", required=True)
    bid.add_argument("--budget-cents", type=int, default=0, help="Optional budget ceiling in cents")
    bid.add_argument("--enforce-price-band", action="store_true", help="Optionally enforce owner's configured priceBandMin..Max")
    bid.add_argument("--commit", action="store_true")

    stg = sub.add_parser("check-stagger")
    stg.add_argument("--owner", required=True)
    stg.add_argument("--min-global-gap-sec", type=int, default=0)
    stg.add_argument("--min-owner-gap-sec", type=int, default=0)
    stg.add_argument("--record", action="store_true")

    args = p.parse_args()
    cfg = load_config(args.config)

    if args.cmd == "claim":
        def op(data, now):
            data["claims"] = {
                k: v for k, v in data.get("claims", {}).items()
                if v.get("status") != "active" or v.get("expiresAt", 0) > now
            }
            existing = data["claims"].get(args.task_id)
            if existing and existing.get("status") == "active" and existing.get("owner") != args.owner:
                return False, {"ok": False, "code": "already_claimed", "claim": existing}
            if existing and existing.get("status") == "submitted" and not args.force:
                return False, {"ok": False, "code": "already_submitted", "claim": existing}
            claim = {
                "taskId": args.task_id,
                "owner": args.owner,
                "status": "active",
                "claimedAt": now,
                "expiresAt": now + args.ttl_min * 60,
                "note": args.note or "",
            }
            data["claims"][args.task_id] = claim
            return True, {"ok": True, "claim": claim}

        ok, res = with_locked_json(cfg["state_file"], lambda: {"claims": {}}, op)
        if ok:
            res["sharedHubMirrored"] = mirror_to_shared_hub(
                cfg, "claim", args.task_id, owner=args.owner, status="active", ttl_min=args.ttl_min, note=args.note, force=args.force
            )
        print(json.dumps(res, ensure_ascii=False, indent=2))
        sys.exit(0 if ok else 2)

    if args.cmd == "release":
        released_owner = ""

        def op(data, now):
            nonlocal released_owner
            existing = data.get("claims", {}).get(args.task_id)
            if not existing:
                return True, {"ok": True, "removed": False}
            released_owner = str(existing.get("owner") or "")
            if args.status in ("submitted", "escalated"):
                existing["status"] = args.status
                existing["updatedAt"] = now
                if args.note:
                    existing["note"] = args.note
                return True, {"ok": True, "claim": existing}
            data["claims"].pop(args.task_id, None)
            return True, {"ok": True, "removed": True}

        ok, res = with_locked_json(cfg["state_file"], lambda: {"claims": {}}, op)
        if ok:
            res["sharedHubMirrored"] = mirror_to_shared_hub(
                cfg, "release", args.task_id, owner=released_owner, status=args.status, note=args.note
            )
        print(json.dumps(res, ensure_ascii=False, indent=2))
        sys.exit(0 if ok else 1)

    if args.cmd == "list":
        def op(data, now):
            data["claims"] = {
                k: v for k, v in data.get("claims", {}).items()
                if v.get("status") != "active" or v.get("expiresAt", 0) > now
            }
            return True, {"ok": True, "claims": list(data["claims"].values())}

        _, res = with_locked_json(cfg["state_file"], lambda: {"claims": {}}, op)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return

    if args.cmd == "check-env":
        violations = []
        warnings = []
        for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
            v = os.environ.get(k, "")
            if any(bad.lower() in v.lower() for bad in cfg["forbidden_hosts"]) or any(pref in v for pref in cfg["port_prefixes"]):
                violations.append(f"Env {k} matches forbidden proxy/host policy")
        _, hub_tok = common.shared_hub_config()
        if not hub_tok or hub_tok.startswith("change-me"):
            warnings.append("SHARED_TOKEN is not yet configured (run ./setup.sh to generate a random token)")
        out = {
            "ok": len(violations) == 0,
            "violations": violations,
            "warnings": warnings,
            "workerTransport": common.get_setting("WORKER_TRANSPORT", "local"),
            "sharedHubConfigured": bool(hub_tok and not hub_tok.startswith("change-me")),
        }
        print(json.dumps(out, ensure_ascii=False, indent=2))
        sys.exit(0 if out["ok"] else 3)

    if args.cmd == "scan":
        root = pathlib.Path(args.path)
        findings = []
        scan_patterns = cfg["patterns"] + build_sibling_identity_patterns(cfg, args.owner)
        files = _iter_scan_files(root)
        for fp in files:
            _scan_file_text(fp, scan_patterns, findings)
        out = {"ok": len(findings) == 0, "scannedFiles": len(files), "findings": findings}
        print(json.dumps(out, ensure_ascii=False, indent=2))
        sys.exit(0 if out["ok"] else 4)

    if args.cmd == "check-similarity":
        text = pathlib.Path(args.path).read_text(encoding="utf-8")
        ok, res = check_similarity_against_store(cfg, args.owner, args.kind, text, commit=args.commit, ref_id=args.ref_id)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        sys.exit(0 if ok else 5)

    if args.cmd == "check-bid":
        obj = json.loads(pathlib.Path(args.path).read_text(encoding="utf-8"))
        errors = []
        pid = str(obj.get("pid", ""))
        amt = int(obj.get("amount", 0) or 0)
        msg = str(obj.get("message", ""))
        prop = str(obj.get("proposal", ""))
        est = str(obj.get("est", ""))
        scope = obj.get("scope") if isinstance(obj.get("scope"), dict) else {}

        if not pid.isdigit() or int(pid) <= 0:
            errors.append("pid must be a positive integer")
        if amt <= 0:
            errors.append("amount must be a positive integer in cents")
        elif args.budget_cents > 0:
            if amt > args.budget_cents:
                errors.append(f"amount {amt} exceeds budget ceiling {args.budget_cents}")
            if args.enforce_price_band:
                prof = load_owner_profile(cfg["profiles_file"], args.owner)
                lo = float(prof["priceBandMin"]) if prof else 0.70
                hi = float(prof["priceBandMax"]) if prof else 1.00
                ratio = amt / float(args.budget_cents)
                if not (lo - 0.01 <= ratio <= hi + 0.01):
                    errors.append(f"price ratio {ratio:.3f} outside configured band [{lo:.2f}, {hi:.2f}]")

        if not msg.strip():
            errors.append("message must not be empty")
        elif len(msg) > API_FIELD_CAPS["message"]:
            errors.append(f"message length {len(msg)} exceeds API cap {API_FIELD_CAPS['message']}")

        if not prop.strip():
            errors.append("proposal must not be empty")
        elif len(prop) > API_FIELD_CAPS["proposal"]:
            errors.append(f"proposal length {len(prop)} exceeds API cap {API_FIELD_CAPS['proposal']}")

        if not est.strip():
            errors.append("est must not be empty")

        fields = [("message", msg), ("proposal", prop)]
        for sk, lim in SCOPE_API_CAPS.items():
            if sk in scope and scope[sk] is not None:
                v = str(scope[sk])
                if len(v) > lim:
                    errors.append(f"scope.{sk} length {len(v)} exceeds API cap {lim}")
                fields.append((f"scope.{sk}", v))
        if "revisions" in scope and scope["revisions"] is not None:
            revs = scope["revisions"]
            if not isinstance(revs, int) or not (0 <= revs <= 10):
                errors.append("scope.revisions must be an integer in 0..10")

        bid_patterns = cfg["patterns"] + build_sibling_identity_patterns(cfg, args.owner)
        for fn, txt in fields:
            for label, pat in bid_patterns:
                if pat.search(txt):
                    errors.append(f"{fn} violates safety pattern {label}")

        sim_ok, sim_res = check_similarity_against_store(
            cfg,
            args.owner,
            "bid",
            msg + "\n" + prop,
            commit=(args.commit and len(errors) == 0),
            ref_id=pid,
        )
        ok = len(errors) == 0 and sim_ok
        out = {
            "ok": ok,
            "code": "ok" if ok else ("bid_validation_failed" if errors else sim_res["code"]),
            "owner": args.owner,
            "pid": pid,
            "errors": errors,
            "crossAccountDedup": sim_res,
        }
        print(json.dumps(out, ensure_ascii=False, indent=2))
        sys.exit(0 if ok else (4 if errors else 5))

    if args.cmd == "check-stagger":
        min_g = args.min_global_gap_sec or cfg["min_global_gap_sec"]
        min_o = args.min_owner_gap_sec or cfg["min_owner_gap_sec"]

        def op(data, now):
            last_g = int(data.get("lastGlobalAt", 0))
            by_owner = data.setdefault("byOwner", {})
            last_o = int(by_owner.get(args.owner, 0))
            wait_sec = max(0, (last_g + min_g) - now, (last_o + min_o) - now)
            if wait_sec > 0:
                jitter = random.randint(2, 9)
                return False, {"ok": False, "code": "rate_stagger_wait", "waitSeconds": wait_sec + jitter, "owner": args.owner}
            if args.record:
                data["lastGlobalAt"] = now
                by_owner[args.owner] = now
            return True, {"ok": True, "owner": args.owner, "recorded": bool(args.record)}

        ok, res = with_locked_json(cfg["pacing_file"], lambda: {"lastGlobalAt": 0, "byOwner": {}}, op)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        sys.exit(0 if ok else 6)


if __name__ == "__main__":
    main()
