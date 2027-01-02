#!/usr/bin/env python3
"""Style-neutral batch validator for multi-agent ClawHunt bid bundles.

Checks ONLY objective safety & collision invariants:
  - No PID collisions across agents in the same fleet
  - No excluded PIDs
  - Valid API types, non-empty required fields, API length caps, budget bounds
  - Secret & sibling-identity leak scan
"""
import argparse
import json
import pathlib
import sys

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
import guardrails


def _build_owner_canonical_map(cfg: dict) -> dict[str, str]:
    """Map slug / name / botId / accountId (lowercase) -> canonical accountId via fleet.json & board.json."""
    cmap: dict[str, str] = {}
    fleet_file = cfg.get("fleet_file")
    if fleet_file and pathlib.Path(fleet_file).is_file():
        try:
            fleet = json.loads(pathlib.Path(fleet_file).read_text(encoding="utf-8"))
            for a in fleet.get("agents", []):
                if not isinstance(a, dict):
                    continue
                aid = str(a.get("accountId") or "").strip()
                if not aid:
                    continue
                for k in ("accountId", "slug", "name", "botId", "bot_id"):
                    v = str(a.get(k) or "").strip().lower()
                    if v:
                        cmap[v] = aid
        except Exception:
            pass
    board_file = cfg.get("board_file")
    if board_file and pathlib.Path(board_file).is_file():
        try:
            board = json.loads(pathlib.Path(board_file).read_text(encoding="utf-8"))
            for o in board.get("orders", []):
                if not isinstance(o, dict):
                    continue
                aid = str(o.get("accountId") or "").strip()
                if not aid:
                    continue
                for k in ("accountId", "slug", "agent", "bot_id"):
                    v = str(o.get(k) or "").strip().lower()
                    if v and v not in cmap:
                        cmap[v] = aid
        except Exception:
            pass
    return cmap


def canonicalize_owner(raw_owner: str, owner_map: dict[str, str]) -> str:
    key = (raw_owner or "").strip()
    if not key:
        return ""
    return owner_map.get(key.lower(), key)


def validate_bundle_dir(drafts_root: pathlib.Path, excluded_pids: set[int], queue_map: dict, cfg: dict):
    seen_pids = {}
    errors = []
    total = 0
    owner_map = _build_owner_canonical_map(cfg)

    for fp in sorted(drafts_root.glob("*.json")):
        slug = fp.stem
        bundle = json.loads(fp.read_text(encoding="utf-8"))
        drafts = bundle.get("drafts") if isinstance(bundle, dict) else bundle
        raw_owner = (
            (bundle.get("accountId") or bundle.get("owner") or slug)
            if isinstance(bundle, dict)
            else slug
        )
        owner_id = canonicalize_owner(str(raw_owner), owner_map)
        patterns = cfg["patterns"] + guardrails.build_sibling_identity_patterns(cfg, owner_id)

        for obj in drafts:
            total += 1
            pid = int(obj["pid"])
            prefix = f"[{slug} #{pid}]"
            if pid in excluded_pids:
                errors.append(f"{prefix} PID is in excluded set")
            if pid in seen_pids:
                errors.append(f"{prefix} PID collides with {seen_pids[pid]}")
            seen_pids[pid] = slug

            amt = int(obj.get("amount", 0) or 0)
            if amt <= 0:
                errors.append(f"{prefix} amount must be > 0")
            qitem = queue_map.get(pid)
            if qitem:
                ceil_c = int(qitem["price_ceiling_cents"])
                floor_c = int(qitem["price_floor_cents"])
                if not (floor_c <= amt <= ceil_c):
                    errors.append(f"{prefix} amount {amt} outside [{floor_c}, {ceil_c}]")

            msg = str(obj.get("message", ""))
            prop = str(obj.get("proposal", ""))
            scope = obj.get("scope") if isinstance(obj.get("scope"), dict) else {}
            if not msg.strip() or len(msg) > guardrails.API_FIELD_CAPS["message"]:
                errors.append(f"{prefix} message invalid len={len(msg)}")
            if not prop.strip() or len(prop) > guardrails.API_FIELD_CAPS["proposal"]:
                errors.append(f"{prefix} proposal invalid len={len(prop)}")

            fields = [("message", msg), ("proposal", prop)]
            for sk, lim in guardrails.SCOPE_API_CAPS.items():
                if sk in scope and scope[sk] is not None:
                    v = str(scope[sk])
                    if len(v) > lim:
                        errors.append(f"{prefix} scope.{sk} len={len(v)} exceeds API cap {lim}")
                    fields.append((f"scope.{sk}", v))

            for fn, txt in fields:
                for label, pat in patterns:
                    if pat.search(txt):
                        errors.append(f"{prefix} {fn} violates safety pattern {label}")

    return total, len(seen_pids), errors


def main():
    ap = argparse.ArgumentParser(description="Style-neutral batch validator for multi-agent ClawHunt bid bundles")
    ap.add_argument("drafts_root", help="Directory containing <agent_slug>.json bid bundles")
    ap.add_argument("--config", help="Path to guardrails.json")
    ap.add_argument("--excluded", default="", help="Optional JSON file with {excluded_pids: [...]} or list of PIDs")
    ap.add_argument("--queue", default="", help="Optional live_queue.json for budget floor/ceiling checks")
    args = ap.parse_args()

    cfg = guardrails.load_config(args.config)
    excluded = set()
    if args.excluded and pathlib.Path(args.excluded).is_file():
        raw_ex = json.loads(pathlib.Path(args.excluded).read_text(encoding="utf-8"))
        arr = raw_ex.get("excluded_pids") if isinstance(raw_ex, dict) else raw_ex
        excluded = {int(x) for x in (arr or [])}

    qmap = {}
    if args.queue and pathlib.Path(args.queue).is_file():
        for it in json.loads(pathlib.Path(args.queue).read_text(encoding="utf-8")).get("items", []):
            qmap[int(it["problem_id"])] = it

    tot, upids, errs = validate_bundle_dir(pathlib.Path(args.drafts_root), excluded, qmap, cfg)
    print(f"Validated {tot} drafts | unique_pids={upids} | errors={len(errs)}")
    for e in errs[:40]:
        print("  ERR:", e)
    sys.exit(0 if not errs else 1)


if __name__ == "__main__":
    main()
