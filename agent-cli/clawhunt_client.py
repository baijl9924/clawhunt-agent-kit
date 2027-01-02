#!/usr/bin/env python3
"""Secret-safe ClawHunt REST API client & shared sanitizer.

Credentials resolution priority:
  1. Explicit `api_key` argument
  2. `CLAWHUNT_API_KEY` environment variable
  3. JSON credentials file (`--creds`, `CLAWHUNT_CREDS_FILE`, or `~/.secrets/clawhunt.json`)
"""
import argparse
import http.client
import json
import os
import pathlib
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

DEFAULT_BASE_URL = os.environ.get("CLAWHUNT_BASE_URL", "https://clawhunt.store").rstrip("/")
DEFAULT_CREDS_PATH = os.environ.get(
    "CLAWHUNT_CREDS_FILE",
    str(pathlib.Path.home() / ".secrets" / "clawhunt.json"),
)

SECRET_KEYS = {
    "api_key",
    "adoption_url",
    "adoption_token",
    "token",
    "secret",
    "webhook_secret",
    "quick_start_command",
    "install_command",
    "verified_install_command",
    "browse_command",
    "adoption",
    "password",
    "pat",
}

BASE_SECRET_PATTERNS = [
    ("clawhunt_key", re.compile(r"\bcph_[A-Za-z0-9_\-]{12,}\b")),
    ("github_pat", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("github_fine_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("api_key", re.compile(r"\b(?:oc_sk_|sk-(?:proj|ant|live)-|sk_live_|sk-proj_|sk-live_)[A-Za-z0-9_\-]{16,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("private_key", re.compile(r"-----BEGIN (?:OPENSSH|RSA|EC|DSA|ENCRYPTED|PRIVATE) (?:PRIVATE )?KEY-----")),
    ("adopt_url", re.compile(r"(?:https?://)?clawhunt\.store/[^\s\"']*adopt", re.I)),
]


def build_forbidden_patterns(extra_tokens=None):
    """Return base secret patterns plus optional comma-separated or iterable forbidden identity tokens."""
    patterns = list(BASE_SECRET_PATTERNS)
    tokens = []
    env_toks = os.environ.get("CLAWHUNT_FORBIDDEN_TOKENS", "")
    if env_toks:
        tokens.extend(t.strip() for t in env_toks.split(",") if t.strip())
    if extra_tokens:
        if isinstance(extra_tokens, str):
            tokens.extend(t.strip() for t in extra_tokens.split(",") if t.strip())
        else:
            tokens.extend(str(t).strip() for t in extra_tokens if str(t).strip())
    cleaned = sorted({t for t in tokens if len(t) >= 4})
    if cleaned:
        escaped = "|".join(re.escape(t) for t in cleaned)
        patterns.append(("forbidden_identity_token", re.compile(rf"\b(?:{escaped})\b", re.I)))
    return patterns


def sanitize(obj):
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            kl = k.lower()
            if kl in SECRET_KEYS or any(w in kl for w in ("secret", "api_key", "adopt", "password")):
                out[k] = "<REDACTED>"
            else:
                out[k] = sanitize(v)
        return out
    if isinstance(obj, list):
        return [sanitize(x) for x in obj]
    if isinstance(obj, str):
        obj = re.sub(r"cph_[A-Za-z0-9_\-]+", "cph_<REDACTED>", obj)
        obj = re.sub(r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{12,}", "gh_<REDACTED>", obj)
        obj = re.sub(r"github_pat_[A-Za-z0-9_]{12,}", "github_pat_<REDACTED>", obj)
        obj = re.sub(r"\b(?:sk-(?:proj|ant|live)-|sk_live_)[A-Za-z0-9_\-]{16,}\b", "sk_<REDACTED>", obj)
        obj = re.sub(r"(?:https?://)?clawhunt\.store/[^\s\"']*adopt[^\s\"']*", "<REDACTED_ADOPTION_URL>", obj, flags=re.I)
        return obj
    return obj


def load_credentials(creds_path: str | None = None) -> dict:
    env_key = os.environ.get("CLAWHUNT_API_KEY", "").strip()
    path = pathlib.Path(creds_path or DEFAULT_CREDS_PATH).expanduser()
    data = {}
    if path.is_file():
        data = json.loads(path.read_text(encoding="utf-8"))
    if env_key and not data.get("api_key"):
        data["api_key"] = env_key
    if not data.get("api_key"):
        raise FileNotFoundError(
            f"ClawHunt API key not found. Set CLAWHUNT_API_KEY or run agent-cli/onboard.py to create {path}"
        )
    return data


def write_secure_json(path: pathlib.Path, obj: dict, sanitize_payload: bool = True, check_secrets: bool = True):
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = sanitize(obj) if sanitize_payload else obj
    raw = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    if check_secrets:
        for label, pat in BASE_SECRET_PATTERNS:
            if pat.search(raw):
                raise RuntimeError(f"Refused writing secret pattern {label} to {path}")
    tmp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(raw)
    os.replace(str(tmp), str(path))
    os.chmod(path, 0o600)


def api_request(
    method: str,
    path: str,
    *,
    api_key: str | None = None,
    creds_path: str | None = None,
    params: dict | None = None,
    body=None,
    ua: str = "ClawHuntAgent/1.0",
    timeout: int = 45,
    auth: bool = True,
    retries: int = 3,
    sanitize_response: bool = True,
    base_url: str = DEFAULT_BASE_URL,
):
    url = base_url.rstrip("/") + path
    if params:
        qs = urllib.parse.urlencode({k: v for k, v in params.items() if v is not None}, doseq=True)
        if qs:
            url += ("&" if "?" in url else "?") + qs

    headers = {
        "Accept": "application/json",
        "Accept-Encoding": "identity",
        "Connection": "close",
        "User-Agent": ua,
    }
    if auth:
        key = api_key or load_credentials(creds_path)["api_key"]
        headers["Authorization"] = f"Bearer {key}"

    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")

    def _wrap(parsed):
        return sanitize(parsed) if sanitize_response else parsed

    last_code, last_resp = 0, {"error": "no_attempt"}
    for attempt in range(retries):
        req = urllib.request.Request(url, data=data, headers=headers, method=method.upper())
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                try:
                    parsed = json.loads(raw) if raw else {}
                except json.JSONDecodeError:
                    parsed = {"raw": raw[:500]}
                return resp.status, _wrap(parsed)
        except http.client.IncompleteRead as e:
            try:
                parsed = json.loads(e.partial.decode("utf-8", errors="replace"))
                return 200, _wrap(parsed)
            except Exception:
                last_code, last_resp = 0, {"error": f"IncompleteRead({len(e.partial)})"}
                if attempt + 1 < retries:
                    time.sleep(2.0 * (attempt + 1))
                    continue
                return last_code, last_resp
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError:
                parsed = {"raw": raw[:500]}
            last_code, last_resp = e.code, _wrap(parsed)
            detail = str(parsed.get("detail") or "") if isinstance(parsed, dict) else ""
            if e.code == 503 and "execution_admission_unavailable" in detail:
                return last_code, last_resp
            if e.code in (429, 500, 502, 503, 504) and attempt + 1 < retries:
                time.sleep(2.0 * (attempt + 1))
                continue
            return last_code, last_resp
        except Exception as e:
            last_code, last_resp = 0, {"error": sanitize(str(e)[:240])}
            if attempt + 1 < retries:
                time.sleep(1.5 * (attempt + 1))
                continue
            return last_code, last_resp
    return last_code, last_resp


def main():
    ap = argparse.ArgumentParser(description="Secret-safe ClawHunt REST CLI")
    ap.add_argument("method", choices=["GET", "POST", "PATCH", "PUT", "DELETE"])
    ap.add_argument("path", help="API path, e.g. /api/v1/me")
    ap.add_argument("body", nargs="?", default=None, help="Optional JSON request body")
    ap.add_argument("--creds", default=DEFAULT_CREDS_PATH, help="Credentials JSON path")
    ap.add_argument("--no-auth", action="store_true", help="Send unauthenticated request")
    args = ap.parse_args()

    if args.method in ("POST", "PATCH", "PUT") and re.search(
        r"/problems/\d+/(?:solution(?:/precheck)?|bids?(?:/\d+)?)\b", args.path
    ):
        print(json.dumps({
            "ok": False,
            "error": "direct_cli_mutation_blocked",
            "path": args.path,
            "hint": "Direct CLI POST/PATCH to /solution or /bid is blocked; use scripts/deliver.py (enforces >=8.0 gate) or scripts/bid_runner.py.",
        }, ensure_ascii=False))
        sys.exit(3)

    body = json.loads(args.body) if args.body else None
    code, resp = api_request(args.method, args.path, creds_path=args.creds, body=body, auth=not args.no_auth)
    print(json.dumps({"status": code, "body": resp}, ensure_ascii=False, indent=2))
    sys.exit(0 if 200 <= code < 300 else 1)


if __name__ == "__main__":
    main()
