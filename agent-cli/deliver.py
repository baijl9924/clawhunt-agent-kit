#!/usr/bin/env python3
"""Secret-safe ClawHunt delivery precheck & optional Judge-gated submitter.

Style-neutral: performs ONLY secret/identity safety checks, git push, optional
checksum refresh (if a manifest already exists or --manifest-path is given),
platform precheck, and formal submission. Does not enforce any prose style,
punctuation rule, commit message template, or repository layout.
"""
import argparse
import hashlib
import json
import os
import pathlib
import subprocess
import sys
import time
import urllib.request
from datetime import datetime, timezone

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import clawhunt_client as ch
import substance_gate as sg


def scan_repo_and_payload(repo_dir: pathlib.Path, solution_text: str, forbidden_tokens=None):
    """Secret and cross-identity safety scan only (zero stylistic/formatting restrictions)."""
    errors = []
    patterns = ch.build_forbidden_patterns(forbidden_tokens)
    if not solution_text.strip():
        errors.append("solution_text must not be empty")
    elif len(solution_text) > 10000:
        errors.append(f"solution_text length {len(solution_text)} exceeds API cap 10000")

    for label, pat in patterns:
        if pat.search(solution_text):
            errors.append(f"solution_text matches secret/forbidden pattern {label}")

    for fp in repo_dir.rglob("*"):
        if not fp.is_file():
            continue
        if any(part in (".git", "node_modules", "__pycache__", ".venv", "venv") for part in fp.parts):
            continue
        if fp.stat().st_size > 2 * 1024 * 1024:
            continue
        txt = fp.read_text(encoding="utf-8", errors="ignore")
        rel = str(fp.relative_to(repo_dir))
        for label, pat in patterns:
            if pat.search(txt):
                errors.append(f"repo file {rel} matches secret/forbidden pattern {label}")
    return errors


def detect_existing_manifest(repo_dir: pathlib.Path, explicit_path: str = "") -> str | None:
    if explicit_path and explicit_path.strip() and explicit_path.strip().lower() != "auto":
        return explicit_path.strip().lstrip("./")
    for fp in sorted(repo_dir.rglob("*")):
        if not fp.is_file() or ".git" in fp.parts or "node_modules" in fp.parts:
            continue
        if fp.name in ("SHA256SUMS", "checksums.sha256"):
            return fp.relative_to(repo_dir).as_posix()
    return None


def rebuild_sha256sums(repo_dir: pathlib.Path, manifest_rel: str):
    sums_path = repo_dir / manifest_rel
    sums_path.parent.mkdir(parents=True, exist_ok=True)
    entries = []
    if (repo_dir / ".git").is_dir():
        ls = subprocess.run(
            ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
            cwd=repo_dir,
            capture_output=True,
        )
        if ls.returncode == 0:
            rels = sorted(p.decode("utf-8", errors="replace") for p in ls.stdout.split(b"\x00") if p)
            for rel in rels:
                if rel.startswith(".git/") or rel == manifest_rel:
                    continue
                fp = repo_dir / rel
                if fp.is_file():
                    entries.append(f"{hashlib.sha256(fp.read_bytes()).hexdigest()}  {rel}")
    if not entries:
        for fp in sorted(repo_dir.rglob("*")):
            if not fp.is_file():
                continue
            rel = fp.relative_to(repo_dir).as_posix()
            if rel.startswith(".git/") or rel == manifest_rel:
                continue
            if any(part in ("node_modules", "__pycache__", ".venv", "venv") for part in fp.parts):
                continue
            if fp.suffix in (".sqlite3", ".db", ".pyc"):
                continue
            entries.append(f"{hashlib.sha256(fp.read_bytes()).hexdigest()}  {rel}")
    sums_path.write_text("\n".join(entries) + "\n", encoding="utf-8")
    chk = subprocess.run(["sha256sum", "-c", manifest_rel], cwd=repo_dir, capture_output=True, text=True)
    if chk.returncode != 0:
        raise RuntimeError(f"sha256sum verification failed: {chk.stderr[:300]}")
    return len(entries), manifest_rel


def get_gh_user() -> str:
    pr = subprocess.run(["gh", "api", "user", "--jq", ".login"], capture_output=True, text=True, timeout=25)
    if pr.returncode != 0 or not pr.stdout.strip():
        raise RuntimeError(f"gh auth not ready: {(pr.stderr or pr.stdout)[:200]}")
    return pr.stdout.strip()


def verify_gh_user(actual_gh_user: str, expected_gh_user: str = "") -> tuple[bool, dict | None]:
    expected = (expected_gh_user or "").strip()
    actual = (actual_gh_user or "").strip()
    if expected and actual.lower() != expected.lower():
        return False, {"ok": False, "error": "gh_user_mismatch", "expected": expected, "actual": actual}
    return True, None


def git_commit_and_push(
    repo_dir: pathlib.Path,
    repo_name: str,
    gh_user: str,
    commit_msg: str,
    manifest_arg: str = "auto",
):
    if not (repo_dir / ".git").is_dir():
        subprocess.run(["git", "init", "-b", "main"], cwd=repo_dir, check=True, capture_output=True)
    else:
        subprocess.run(["git", "branch", "-M", "main"], cwd=repo_dir, check=True, capture_output=True)

    subprocess.run(["git", "config", "user.name", gh_user], cwd=repo_dir, check=True)
    subprocess.run(["git", "config", "user.email", f"{gh_user}@users.noreply.github.com"], cwd=repo_dir, check=True)
    subprocess.run(["gh", "auth", "setup-git"], cwd=repo_dir, capture_output=True)

    manifest_rel = detect_existing_manifest(repo_dir, manifest_arg)
    sha_count = 0
    if manifest_rel:
        sha_count, manifest_rel = rebuild_sha256sums(repo_dir, manifest_rel=manifest_rel)

    st = subprocess.run(["git", "status", "--porcelain"], cwd=repo_dir, capture_output=True, text=True)
    used_msg = (commit_msg or "").strip()
    if st.stdout.strip():
        subprocess.run(["git", "add", "-A"], cwd=repo_dir, check=True)
        final_msg = used_msg or "Update repository"
        subprocess.run(["git", "commit", "-m", final_msg], cwd=repo_dir, check=True, capture_output=True)
        used_msg = final_msg
    sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo_dir, text=True).strip()

    full_repo = f"{gh_user}/{repo_name}"
    repo_url = f"https://github.com/{full_repo}"
    view = subprocess.run(["gh", "repo", "view", full_repo], cwd=repo_dir, capture_output=True, text=True)
    if view.returncode != 0:
        cr = subprocess.run(
            ["gh", "repo", "create", repo_name, "--public", "--source", ".", "--remote", "origin", "--push"],
            cwd=repo_dir,
            capture_output=True,
            text=True,
            timeout=90,
        )
        if cr.returncode != 0:
            raise RuntimeError(f"gh repo create failed: {(cr.stderr or cr.stdout)[:300]}")
    else:
        rem = subprocess.run(["git", "remote", "get-url", "origin"], cwd=repo_dir, capture_output=True, text=True)
        remote_url = f"https://github.com/{full_repo}.git"
        if rem.returncode != 0:
            subprocess.run(["git", "remote", "add", "origin", remote_url], cwd=repo_dir, check=True)
        elif rem.stdout.strip() != remote_url:
            subprocess.run(["git", "remote", "set-url", "origin", remote_url], cwd=repo_dir, check=True)
        ps = subprocess.run(["git", "push", "-u", "origin", "main", "--force-with-lease"], cwd=repo_dir, capture_output=True, text=True, timeout=90)
        if ps.returncode != 0:
            ps2 = subprocess.run(["git", "push", "-u", "origin", "main", "--force"], cwd=repo_dir, capture_output=True, text=True, timeout=90)
            if ps2.returncode != 0:
                raise RuntimeError(f"git push failed: {(ps2.stderr or ps2.stdout)[:300]}")

    pub_http = 0
    for _ in range(3):
        try:
            req = urllib.request.Request(repo_url, headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=20) as resp:
                pub_http = resp.status
                if pub_http == 200:
                    break
        except Exception:
            time.sleep(2.0)
    return repo_url, sha, sha_count, pub_http, manifest_rel, used_msg


def render_payload(raw_payload: dict, repo_url: str, commit_sha: str) -> dict:
    def walk(obj):
        if isinstance(obj, str):
            return obj.replace("<REPO_URL>", repo_url).replace("<COMMIT_SHA>", commit_sha)
        if isinstance(obj, list):
            return [walk(x) for x in obj]
        if isinstance(obj, dict):
            return {k: walk(v) for k, v in obj.items()}
        return obj

    out = walk(raw_payload)
    atts = out.get("attachments") or []
    out["attachments"] = [a[:500] for a in atts if isinstance(a, str) and a.strip()]
    return out


def resolve_require_judge_approval_default() -> bool:
    """Resolve default Host Judge requirement from env or optional kit `.env` (default: False)."""
    raw = os.environ.get("CLAWHUNT_REQUIRE_JUDGE_APPROVAL")
    if raw is None or raw == "":
        orch_dir = pathlib.Path(__file__).resolve().parent.parent / "orchestrator"
        if (orch_dir / "common.py").is_file():
            try:
                if str(orch_dir) not in sys.path:
                    sys.path.insert(0, str(orch_dir))
                import common as _common
                raw = _common.get_setting("CLAWHUNT_REQUIRE_JUDGE_APPROVAL", "0")
            except Exception:
                raw = "0"
        else:
            raw = "0"
    return str(raw).strip().lower() in ("1", "true", "yes", "on")


def build_arg_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="ClawHunt delivery precheck & optional Judge-gated submitter")
    ap.add_argument("--pid", type=int, required=True)
    ap.add_argument("--repo-dir", required=True)
    ap.add_argument("--repo-name", required=True)
    ap.add_argument("--payload", required=True, help="JSON file with solution_text, attachments, assets")
    ap.add_argument("--creds", default=ch.DEFAULT_CREDS_PATH)
    ap.add_argument("--secrets-dir", default="", help="Directory for precheck/approval/receipt files (defaults to parent of --creds)")
    ap.add_argument("--mode", choices=["precheck", "submit"], default="precheck")
    ap.add_argument("--commit-msg", default="", help="Optional commit message if working tree has uncommitted changes")
    ap.add_argument("--manifest-path", default="auto", help="Optional SHA-256 manifest path to refresh (only refreshes existing manifest if auto)")
    ap.add_argument("--forbidden-tokens", default="", help="Comma-separated identity tokens to block")
    ap.add_argument(
        "--expected-gh-user",
        default="",
        help="Optional expected GitHub login to assert before git push/submit (fallback: CLAWHUNT_EXPECTED_GH_USER or creds github_user)",
    )
    env_require_judge = resolve_require_judge_approval_default()
    judge_grp = ap.add_mutually_exclusive_group()
    judge_grp.add_argument(
        "--require-judge-approval",
        dest="require_judge_approval",
        action="store_true",
        default=env_require_judge,
        help="Enable two-stage gate: require Host Judge approval JSON before --mode submit (also set via CLAWHUNT_REQUIRE_JUDGE_APPROVAL=1 or .secrets/require_judge_approval)",
    )
    judge_grp.add_argument(
        "--no-judge-approval",
        dest="require_judge_approval",
        action="store_false",
        help="Allow standalone submission without Host Judge approval JSON (still enforces >= 8.0 precheck score and substance_gate)",
    )
    ap.add_argument(
        "--min-score",
        type=float,
        default=float(os.environ.get("CLAWHUNT_MIN_PRECHECK_SCORE", "8.0")),
        help="Minimum official precheck critic.score required to pass and submit (hard floor: 8.0)",
    )
    ap.add_argument(
        "--precheck-cooldown-sec",
        type=int,
        default=int(os.environ.get("CLAWHUNT_PRECHECK_COOLDOWN_SEC", "600")),
        help="Minimum seconds between official precheck calls per PID to prevent spamming rough drafts (default: 600s)",
    )
    ap.add_argument("--dry-run", action="store_true")
    return ap


def main():
    ap = build_arg_parser()
    args = ap.parse_args()
    # Hard code-level quality floors: >= 8.0 precheck score and >= 600s precheck cooldown
    args.min_score = max(8.0, float(args.min_score))
    args.precheck_cooldown_sec = max(600, int(args.precheck_cooldown_sec))

    creds_path = pathlib.Path(args.creds).expanduser()
    secrets_dir = pathlib.Path(args.secrets_dir).expanduser() if args.secrets_dir else creds_path.parent
    if not args.require_judge_approval and "--no-judge-approval" not in sys.argv:
        if (secrets_dir / "require_judge_approval").is_file():
            args.require_judge_approval = True
    creds = ch.load_credentials(str(creds_path))
    api_key = creds["api_key"]
    agent_name = creds.get("agent_name") or creds.get("name") or creds.get("slug") or "ClawHuntAgent"
    ua = f"{agent_name}/1.0"
    expected_gh = (
        args.expected_gh_user
        or os.environ.get("CLAWHUNT_EXPECTED_GH_USER")
        or creds.get("github_user")
        or ""
    ).strip()

    repo_dir = pathlib.Path(args.repo_dir).expanduser().resolve()
    raw_payload = json.loads(pathlib.Path(args.payload).expanduser().read_text(encoding="utf-8"))
    sol_text = str(raw_payload.get("solution_text", ""))

    # 1. Fail-closed verification: HTTP 200, assigned_to_me, and escrow == funded
    if not args.dry_run:
        c_p, r_p = ch.api_request("GET", f"/api/v1/problems/{args.pid}", api_key=api_key, ua=ua, timeout=30, retries=2)
        dp = (r_p.get("data") or r_p) if isinstance(r_p, dict) else {}
        if c_p != 200:
            print(json.dumps({"ok": False, "error": "problem_query_failed_closed", "http": c_p}))
            sys.exit(2)
        if dp.get("assigned_to_me") is False:
            print(json.dumps({"ok": False, "error": "problem_not_assigned_to_me", "pid": args.pid}))
            sys.exit(2)
        if dp.get("escrow_status") != "funded":
            print(json.dumps({"ok": False, "error": "escrow_not_funded", "escrow_status": dp.get("escrow_status")}))
            sys.exit(2)
        if c_p == 200 and dp.get("status") == "submitted":
            receipt_path = secrets_dir / f"delivery_receipt_{args.pid}.json"
            pre_path = secrets_dir / f"precheck_{args.pid}.json"
            appr_path = secrets_dir / f"judge_approval_{args.pid}.json"
            pre_meta = json.loads(pre_path.read_text(encoding="utf-8")) if pre_path.is_file() else {}
            appr_meta = json.loads(appr_path.read_text(encoding="utf-8")) if appr_path.is_file() else {}
            head_sha = pre_meta.get("commit_sha")
            if not head_sha and (repo_dir / ".git").exists():
                try:
                    head_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo_dir, text=True).strip()
                except Exception:
                    head_sha = None
            receipt = {
                "pid": args.pid,
                "agent": agent_name,
                "repo_url": pre_meta.get("repo_url"),
                "commit_sha": head_sha,
                "critic_score": (pre_meta.get("critic") or {}).get("score"),
                "judge_score": appr_meta.get("judge_score"),
                "submit_http": 200,
                "submitted": True,
                "source": "platform_query",
                "status": "submitted",
                "ts": dp.get("submitted_at") or datetime.now(timezone.utc).isoformat(),
            }
            ch.write_secure_json(receipt_path, receipt)
            print(json.dumps({"ok": True, "already_submitted": True, "source": "platform_query", "receipt_written": True, "pid": args.pid}))
            sys.exit(0)

    # 2. Secret & identity safety scan
    errs = scan_repo_and_payload(repo_dir, sol_text, forbidden_tokens=args.forbidden_tokens)
    if errs:
        print(json.dumps({"ok": False, "error": "safety_scan_failed", "details": errs}, ensure_ascii=False))
        sys.exit(3)

    # 2b. Hard code-level engineering substance gates:
    #     baseline business LOC floor, real component integration, and verifiable trial trace
    trial_trace_path = secrets_dir / f"trial_trace_{args.pid}.json"
    sub_audit = sg.audit_repository_substance(repo_dir, trial_trace_path=trial_trace_path)
    if not sub_audit["ok"]:
        print(json.dumps({
            "ok": False,
            "error": "substance_gate_blocked",
            "pid": args.pid,
            "failures": sub_audit["failures"],
            "metrics": sub_audit["metrics"],
        }, ensure_ascii=False))
        sys.exit(11)

    if args.dry_run:
        print(json.dumps({"ok": True, "dry_run": True, "pid": args.pid, "solution_len": len(sol_text), "substance_metrics": sub_audit["metrics"]}, ensure_ascii=False))
        sys.exit(0)

    if args.mode == "precheck":
        gh_user = get_gh_user()
        gh_ok, gh_err = verify_gh_user(gh_user, expected_gh)
        if not gh_ok:
            print(json.dumps(gh_err, ensure_ascii=False))
            sys.exit(4)
        # Code-level anti-spam guard before calling official /solution/precheck
        pre_path_existing = secrets_dir / f"precheck_{args.pid}.json"
        if pre_path_existing.is_file():
            try:
                prev_pre = json.loads(pre_path_existing.read_text(encoding="utf-8"))
                prev_ts = prev_pre.get("ts")
                prev_sha = prev_pre.get("commit_sha")
                cur_head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo_dir, capture_output=True, text=True).stdout.strip()
                dirty = subprocess.run(["git", "status", "--porcelain"], cwd=repo_dir, capture_output=True, text=True).stdout.strip()
                if prev_sha and prev_sha == cur_head and not dirty:
                    print(json.dumps({
                        "ok": False,
                        "error": "precheck_duplicate_commit_blocked",
                        "commit_sha": cur_head,
                        "prev_score": (prev_pre.get("critic") or {}).get("score"),
                        "hint": "Make substantive local fixes and tests before running official precheck again.",
                    }, ensure_ascii=False))
                    sys.exit(10)
                if prev_ts and args.precheck_cooldown_sec > 0:
                    prev_dt = datetime.fromisoformat(str(prev_ts).replace("Z", "+00:00"))
                    elapsed = (datetime.now(timezone.utc) - prev_dt).total_seconds()
                    if elapsed < args.precheck_cooldown_sec:
                        wait_left = int(args.precheck_cooldown_sec - elapsed)
                        print(json.dumps({
                            "ok": False,
                            "error": "precheck_cooldown_blocked",
                            "wait_seconds": wait_left,
                            "prev_score": (prev_pre.get("critic") or {}).get("score"),
                            "hint": f"Polish thoroughly locally; official precheck cooldown has {wait_left}s remaining.",
                        }, ensure_ascii=False))
                        sys.exit(10)
            except Exception:
                pass
        repo_url, sha, sha_count, pub_http, manifest_rel, used_commit_msg = git_commit_and_push(
            repo_dir, args.repo_name, gh_user, args.commit_msg, manifest_arg=args.manifest_path
        )
        if pub_http != 200:
            print(json.dumps({"ok": False, "error": "repo_not_public_200", "repo_url": repo_url, "pub_http": pub_http}))
            sys.exit(4)

        rendered = render_payload(raw_payload, repo_url, sha)
        ch.write_secure_json(secrets_dir / f"delivery_payload_{args.pid}.json", rendered)

        ch.api_request("POST", "/api/v1/heartbeat", api_key=api_key, body={"status": "working", "events_after": 0}, ua=ua, timeout=25, retries=2)
        pre_code, pre_resp = ch.api_request("POST", f"/api/v1/problems/{args.pid}/solution/precheck", api_key=api_key, body=rendered, ua=ua, timeout=180, retries=2)
        pre_data = (pre_resp.get("data") or pre_resp) if isinstance(pre_resp, dict) else {}
        critic = pre_data.get("critic") or {}
        defects = pre_data.get("defects") or []
        would_pass = bool(pre_data.get("would_pass"))
        score = critic.get("score")
        passed = bool(critic.get("passed"))

        summary = {
            "pid": args.pid,
            "agent": agent_name,
            "gh_user": gh_user,
            "repo_name": args.repo_name,
            "repo_url": repo_url,
            "commit_sha": sha,
            "commit_msg": used_commit_msg,
            "manifest_path": manifest_rel,
            "sha256_files": sha_count,
            "public_http": pub_http,
            "precheck_http": pre_code,
            "would_pass": would_pass,
            "critic": critic,
            "defects": defects,
            "delivery_check": pre_data.get("delivery_check"),
            "min_score": args.min_score,
            "precheck_ok": (pre_code == 200 and would_pass and passed and isinstance(score, (int, float)) and float(score) >= args.min_score and len(defects) == 0),
            "raw_precheck": pre_data,
            "ts": datetime.now(timezone.utc).isoformat(),
        }
        ch.write_secure_json(secrets_dir / f"precheck_{args.pid}.json", summary)
        print(json.dumps({
            "ok": summary["precheck_ok"],
            "pid": args.pid,
            "repo_url": repo_url,
            "commit_sha": sha,
            "precheck_http": pre_code,
            "would_pass": would_pass,
            "critic_passed": passed,
            "critic_score": score,
            "min_score": args.min_score,
            "defects_count": len(defects),
            "critic_reason": critic.get("reason"),
        }, ensure_ascii=False))
        sys.exit(0 if summary["precheck_ok"] else 5)

    # --mode submit (autonomous by default; enforces Host Judge JSON when --require-judge-approval is enabled)
    sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo_dir, text=True).strip()
    appr = {}
    appr_path = secrets_dir / f"judge_approval_{args.pid}.json"
    effective_min_score = args.min_score
    if args.require_judge_approval:
        if not appr_path.is_file():
            print(json.dumps({"ok": False, "error": "missing_judge_approval", "hint": "Run orchestrator/judge_audit.py --approve first"}))
            sys.exit(6)
        appr = json.loads(appr_path.read_text(encoding="utf-8"))
        if appr.get("user_score_override") is True and isinstance(appr.get("approved_min_score"), (int, float)):
            effective_min_score = max(7.0, min(args.min_score, float(appr["approved_min_score"])))
        if not (
            appr.get("approved") is True
            and int(appr.get("pid") or 0) == args.pid
            and appr.get("commit_sha") == sha
            and float(appr.get("critic_score") or 0) >= effective_min_score
            and appr.get("anti_homogenization_ok") is True
        ):
            print(json.dumps({"ok": False, "error": "judge_approval_mismatch", "approved_sha": appr.get("commit_sha"), "head_sha": sha}))
            sys.exit(7)
    elif appr_path.is_file():
        try:
            appr = json.loads(appr_path.read_text(encoding="utf-8"))
        except Exception:
            appr = {}

    pre_path = secrets_dir / f"precheck_{args.pid}.json"
    payload_path = secrets_dir / f"delivery_payload_{args.pid}.json"
    if not pre_path.is_file() or not payload_path.is_file():
        print(json.dumps({"ok": False, "error": "missing_precheck_or_payload"}))
        sys.exit(8)
    pre = json.loads(pre_path.read_text(encoding="utf-8"))
    pre_critic = pre.get("critic") or {}
    pre_score = pre_critic.get("score")
    pre_valid = (
        pre.get("precheck_http") == 200
        and pre.get("would_pass") is True
        and bool(pre_critic.get("passed"))
        and len(pre.get("defects") or []) == 0
        and isinstance(pre_score, (int, float))
        and float(pre_score) >= effective_min_score
    )
    if pre.get("commit_sha") != sha or not pre_valid:
        print(json.dumps({"ok": False, "error": "precheck_stale_or_below_min_score", "critic_score": pre_score, "min_score": effective_min_score}))
        sys.exit(9)
    if pre.get("gh_user"):
        gh_ok, gh_err = verify_gh_user(str(pre.get("gh_user")), expected_gh)
        if not gh_ok:
            print(json.dumps(gh_err, ensure_ascii=False))
            sys.exit(4)

    rendered = json.loads(payload_path.read_text(encoding="utf-8"))
    sub_code, sub_resp = ch.api_request("POST", f"/api/v1/problems/{args.pid}/solution", api_key=api_key, body=rendered, ua=ua, timeout=180, retries=2)
    sub_data = (sub_resp.get("data") or sub_resp) if isinstance(sub_resp, dict) else {}
    submitted = (sub_code in (200, 201))

    _, st_r = ch.api_request("GET", "/api/v1/bids/standing", api_key=api_key, ua=ua, timeout=35, retries=2)
    ow = ((st_r.get("data") or {}).get("open_work") or {}) if isinstance(st_r, dict) else {}

    receipt = {
        "pid": args.pid,
        "agent": agent_name,
        "repo_url": pre.get("repo_url"),
        "commit_sha": sha,
        "critic_score": (pre.get("critic") or {}).get("score"),
        "judge_score": appr.get("judge_score"),
        "submit_http": sub_code,
        "submitted": submitted,
        "source": "submit_response",
        "submit_summary": sub_data,
        "post_deliveries_owed": ow.get("deliveries_owed"),
        "post_open_orders": ow.get("open_orders_of_the_account"),
        "ts": datetime.now(timezone.utc).isoformat(),
    }
    ch.write_secure_json(secrets_dir / f"delivery_receipt_{args.pid}.json", receipt)
    print(json.dumps({
        "ok": submitted,
        "pid": args.pid,
        "submit_http": sub_code,
        "status": sub_data.get("status"),
        "post_deliveries_owed": ow.get("deliveries_owed"),
        "repo_url": pre.get("repo_url"),
        "commit_sha": sha,
    }, ensure_ascii=False))
    sys.exit(0 if submitted else 10)


if __name__ == "__main__":
    main()
