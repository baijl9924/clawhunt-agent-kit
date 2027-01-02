#!/usr/bin/env python3
"""Style-neutral per-agent scheduling slot and optional pricing-band registry.

Assigns ONLY objective operational parameters (staggered cron offset, jitter window,
and optional advisory price band) so agents in a multi-agent fleet avoid synchronized
request bursts. Never prescribes writing tone, proposal structure, directory layout,
or commit style.
"""
import argparse
import fcntl
import hashlib
import json
import os
import pathlib
import sys
from collections import Counter

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
import common
import worker_transport as wt

DEFAULT_PRICE_BANDS = [
    (0.75, 0.85),
    (0.78, 0.88),
    (0.80, 0.90),
    (0.82, 0.92),
    (0.85, 0.95),
]


def load_profiles_path(config_path: str | None = None) -> pathlib.Path:
    if os.environ.get("GUARDRAILS_PROFILES_FILE"):
        return common.resolve_project_path(os.environ["GUARDRAILS_PROFILES_FILE"])
    p = common.resolve_project_path(config_path) if config_path else common.default_guardrails_config()
    cfg = json.loads(p.read_text(encoding="utf-8")) if p.is_file() else {}
    return common.resolve_project_path(cfg.get("profilesFile") or (common.STATE_DIR / "account-profiles.json"))


def make_slot(account_id: str, name: str, group_name: str, slot_idx: int) -> dict:
    h = int(hashlib.sha256(account_id.encode("utf-8")).hexdigest()[:12], 16)
    band = DEFAULT_PRICE_BANDS[h % len(DEFAULT_PRICE_BANDS)]
    cron_offset_min = 5 + ((slot_idx * 7 + (h % 5)) % 50)
    jitter_min = 10 + (h % 12)
    jitter_max = jitter_min + 20 + ((h // 13) % 25)
    return {
        "accountId": account_id,
        "name": name,
        "groupName": group_name,
        "priceBandMin": band[0],
        "priceBandMax": band[1],
        "cronOffsetMin": cron_offset_min,
        "jitterSecMin": jitter_min,
        "jitterSecMax": jitter_max,
    }


def main():
    ap = argparse.ArgumentParser(description="Style-neutral per-agent scheduling slot registry")
    ap.add_argument("--config", help="Path to guardrails.json")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("sync", help="Sync operational scheduling slots for configured fleet agents")
    sh = sub.add_parser("show", help="Show operational slot for one agent")
    sh.add_argument("account_id")
    sub.add_parser("stats", help="Show fleet slot distribution")
    args = ap.parse_args()

    profiles_path = load_profiles_path(args.config)
    profiles_path.parent.mkdir(parents=True, exist_ok=True)
    existing = json.loads(profiles_path.read_text(encoding="utf-8")) if profiles_path.is_file() else {"profiles": {}}

    if args.cmd == "sync":
        listing = wt.list_workers()
        raw_workers = list(listing.get("workers") or []) + list(listing.get("muses") or [])
        workers = []
        seen_aids = set()
        for m in raw_workers:
            if not isinstance(m, dict):
                continue
            aid = str(m.get("accountId") or "").strip()
            if not aid or aid in seen_aids:
                continue
            seen_aids.add(aid)
            workers.append(m)
        with open(profiles_path, "a+", encoding="utf-8") as f:
            fcntl.flock(f.fileno(), fcntl.LOCK_EX)
            f.seek(0)
            raw_cur = f.read().strip()
            cur = json.loads(raw_cur) if raw_cur else {"profiles": {}}
            profiles = cur.get("profiles", {})
            added = 0
            for idx, m in enumerate(workers):
                aid = m["accountId"]
                if aid not in profiles:
                    profiles[aid] = make_slot(aid, m.get("name", ""), m.get("groupName", ""), idx)
                    added += 1
                else:
                    profiles[aid]["name"] = m.get("name", profiles[aid].get("name", ""))
                    profiles[aid]["groupName"] = m.get("groupName", profiles[aid].get("groupName", ""))
            f.seek(0)
            f.truncate()
            f.write(json.dumps({"profiles": profiles}, ensure_ascii=False, indent=2) + "\n")
            f.flush()
            os.fsync(f.fileno())
        print(json.dumps({"ok": True, "total": len(profiles), "added": added, "path": str(profiles_path)}, ensure_ascii=False))
        return

    profiles = existing.get("profiles", {})
    if args.cmd == "stats":
        bands = Counter((p.get("priceBandMin"), p.get("priceBandMax")) for p in profiles.values())
        offsets = sorted(int(p.get("cronOffsetMin", 0)) for p in profiles.values())
        print(json.dumps({
            "total": len(profiles),
            "uniquePriceBands": len(bands),
            "cronOffsetRangeMin": [offsets[0], offsets[-1]] if offsets else [],
        }, ensure_ascii=False, indent=2))
        return

    prof = profiles.get(args.account_id) or make_slot(args.account_id, args.account_id, "", 0)
    print(json.dumps(prof, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
