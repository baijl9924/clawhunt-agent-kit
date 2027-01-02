#!/usr/bin/env python3
"""Style-neutral single-submission API schema and secret safety validator."""
import argparse
import json
import pathlib
import re
import sys

FIELD_CAPS = {"message": 2000, "proposal": 10000}
SCOPE_CAPS = {
    "deliverables": 1500,
    "format": 300,
    "exclusions": 1000,
    "materials": 1000,
    "timeline": 300,
    "evidence": 1000,
}
SECRET_RES = [
    re.compile(r"\bcph_[A-Za-z0-9_\-]{12,}\b"),
    re.compile(r"\boc_sk_[A-Za-z0-9_\-]{12,}\b"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{16,}\b"),
    re.compile(r"\bsk-(?:proj|ant|live)-[A-Za-z0-9_\-]{16,}\b"),
    re.compile(r"\bsk_live_[A-Za-z0-9_\-]{16,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    re.compile(r"-----BEGIN (?:(?:OPENSSH|RSA|EC|DSA|ENCRYPTED)\s+)?PRIVATE KEY-----|-----BEGIN (?:OPENSSH|RSA|EC|DSA|ENCRYPTED|PRIVATE) KEY-----"),
    re.compile(r"\bBearer\s+(?!(?:your[_-]|example|placeholder|dummy|fake[_-]|sample|changeme|redacted|<|\{|\$))[A-Za-z0-9._~+/=-]{20,}\b"),
    re.compile(r"(?:https?://)?clawhunt\.store/[^\s\"']*adopt[^\s\"']*", re.I),
]


def validate_submission(obj, manifest=None, expected_slug=None, excluded_pids=None):
    errors = []
    excluded = set(excluded_pids or [])

    if not isinstance(obj, dict):
        return ["Root JSON value must be an object."]

    pid = obj.get("pid")
    if not isinstance(pid, int) or pid <= 0:
        return ["pid must be a positive integer."]
    if pid in excluded:
        errors.append(f"pid {pid} is in excluded list.")

    bid_meta = None
    if manifest and isinstance(manifest, dict):
        bid_meta = (manifest.get("bids") or {}).get(str(pid))
        if bid_meta is None:
            errors.append(f"pid {pid} is not in manifest.")
        else:
            if expected_slug and bid_meta.get("assigned_to") != expected_slug:
                errors.append(f"pid {pid} is assigned to {bid_meta.get('assigned_to')}, not {expected_slug}.")
            if bid_meta.get("bid_id") and obj.get("bid_id") != bid_meta.get("bid_id"):
                errors.append(f"bid_id mismatch: got {obj.get('bid_id')}, expected {bid_meta.get('bid_id')}.")

    amount = obj.get("amount")
    if not isinstance(amount, int) or amount <= 0:
        errors.append("amount must be a positive integer in cents.")
    elif bid_meta:
        floor_c = int(bid_meta.get("floor_cents", 1))
        budget_c = int(bid_meta.get("budget_cents", 10_000_000))
        if amount < floor_c or amount > budget_c:
            errors.append(f"amount {amount} outside allowed [{floor_c}, {budget_c}] cents.")

    est = obj.get("est")
    if not isinstance(est, str) or not est.strip() or len(est) > 100:
        errors.append("est must be a non-empty string (<= 100 chars).")

    msg, prop = obj.get("message"), obj.get("proposal")
    scope = obj.get("scope") if isinstance(obj.get("scope"), dict) else {}
    if not isinstance(msg, str) or not msg.strip():
        errors.append("message must be a non-empty string.")
    if not isinstance(prop, str) or not prop.strip():
        errors.append("proposal must be a non-empty string.")

    text_fields = []
    if isinstance(msg, str):
        text_fields.append(("message", msg, FIELD_CAPS["message"]))
    if isinstance(prop, str):
        text_fields.append(("proposal", prop, FIELD_CAPS["proposal"]))
    for k, lim in SCOPE_CAPS.items():
        if isinstance(scope.get(k), str):
            text_fields.append((f"scope.{k}", scope[k], lim))

    if "revisions" in scope and scope["revisions"] is not None:
        if not isinstance(scope["revisions"], int) or not (0 <= scope["revisions"] <= 10):
            errors.append("scope.revisions must be an integer between 0 and 10.")

    for fname, txt, lim in text_fields:
        if len(txt) > lim:
            errors.append(f"{fname} length {len(txt)} exceeds API cap {lim}.")
        for sre in SECRET_RES:
            if sre.search(txt):
                errors.append(f"{fname} matched secret/token pattern.")

    return errors


def main():
    ap = argparse.ArgumentParser(description="Validate a single ClawHunt bid submission JSON (schema & secret safety)")
    ap.add_argument("target", help="Path to submission JSON")
    ap.add_argument("--manifest", default="")
    ap.add_argument("--slug", default="")
    ap.add_argument("--excluded", default="", help="Optional JSON file with excluded PIDs")
    args = ap.parse_args()

    manifest = json.loads(pathlib.Path(args.manifest).read_text(encoding="utf-8")) if args.manifest and pathlib.Path(args.manifest).is_file() else None
    excluded = set()
    if args.excluded and pathlib.Path(args.excluded).is_file():
        raw_ex = json.loads(pathlib.Path(args.excluded).read_text(encoding="utf-8"))
        arr = raw_ex.get("excluded_pids") if isinstance(raw_ex, dict) else raw_ex
        excluded = {int(x) for x in (arr or [])}

    obj = json.loads(pathlib.Path(args.target).read_text(encoding="utf-8"))
    errors = validate_submission(obj, manifest=manifest, expected_slug=args.slug or None, excluded_pids=excluded)
    print(json.dumps({"file": args.target, "pid": obj.get("pid") if isinstance(obj, dict) else None, "ok": len(errors) == 0, "errors": errors}, ensure_ascii=False, indent=2))
    sys.exit(0 if not errors else 1)


if __name__ == "__main__":
    main()
