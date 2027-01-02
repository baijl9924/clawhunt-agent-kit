#!/usr/bin/env python3
"""Unit tests for local worker_transport, worker_ctl, agent-cli sanitizer, and layout-agnostic judge_audit."""
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
ORCH = REPO_ROOT / "orchestrator"
AGENT_CLI = REPO_ROOT / "agent-cli"

sys.path.insert(0, str(AGENT_CLI))
import clawhunt_client as ch
import deliver as deliver_cli


class TestWorkerTransportAndJudge(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory(prefix="ch_test_wt_")
        self.root = pathlib.Path(self.td.name)
        self.fleet_path = self.root / "fleet.json"
        self.fleet_path.write_text(json.dumps({
            "groups": [{"id": "code", "name": "Code Squad"}],
            "agents": [
                {"accountId": "agent-01", "slug": "agent-01", "name": "BuilderAlpha", "group": "code", "github_user": "builder-gh"},
            ],
        }), encoding="utf-8")
        self.cfg_path = self.root / "guardrails.json"
        self.cfg_path.write_text(json.dumps({
            "stateFile": str(self.root / "claims.json"),
            "profilesFile": str(self.root / "profiles.json"),
            "fingerprintsFile": str(self.root / "fingerprints.json"),
            "pacingFile": str(self.root / "pacing.json"),
            "boardFile": str(self.root / "board.json"),
            "fleetFile": str(self.fleet_path),
            "maxCrossAccountSimilarity": 0.35,
        }), encoding="utf-8")
        self.env = {
            **os.environ,
            "WORKER_TRANSPORT": "local",
            "CLAWHUNT_FLEET_FILE": str(self.fleet_path),
            "CLAWHUNT_WORKSPACES_DIR": str(self.root / "workspaces"),
            "GUARDRAILS_CONFIG": str(self.cfg_path),
            "GUARDRAILS_MIRROR_SHARED_HUB": "0",
        }

    def tearDown(self):
        self.td.cleanup()

    def run_py(self, script: pathlib.Path, *args):
        return subprocess.run([sys.executable, str(script), *args], env=self.env, capture_output=True, text=True)

    def test_sanitizer_redacts_all_secret_forms(self):
        dirty = {
            "api_key": "cph_supersecretkey1234567890",
            "adoption_url": "https://clawhunt.store/adopt/token123",
            "note": "leaked ghp_1234567890abcdefghijklmno and github_pat_1234567890abcdefghijklmno",
        }
        clean = ch.sanitize(dirty)
        self.assertEqual(clean["api_key"], "<REDACTED>")
        self.assertEqual(clean["adoption_url"], "<REDACTED>")
        self.assertNotIn("1234567890", clean["note"])
        self.assertIn("<REDACTED>", clean["note"])

    def test_local_worker_ctl_filesystem_send_and_escalations(self):
        p_health = self.run_py(ORCH / "worker_ctl.py", "health")
        self.assertEqual(p_health.returncode, 0)
        self.assertEqual(json.loads(p_health.stdout)["transport"], "local")

        src_file = self.root / "hello.txt"
        src_file.write_text("hello sandbox\n", encoding="utf-8")
        p_wr = self.run_py(ORCH / "worker_ctl.py", "fs-write", "agent-01", "work/hello.txt", "--in", str(src_file))
        self.assertEqual(p_wr.returncode, 0)

        p_ls = self.run_py(ORCH / "worker_ctl.py", "fs-ls", "agent-01", "work")
        self.assertEqual(p_ls.returncode, 0)
        names = [e["name"] for e in json.loads(p_ls.stdout)["data"]["entries"]]
        self.assertIn("hello.txt", names)

        p_rd = self.run_py(ORCH / "worker_ctl.py", "fs-read", "agent-01", "work/hello.txt", "--raw")
        self.assertEqual(p_rd.returncode, 0)
        self.assertEqual(p_rd.stdout, "hello sandbox\n")

        p_trav = self.run_py(ORCH / "worker_ctl.py", "fs-read", "agent-01", "../etc/passwd")
        self.assertNotEqual(p_trav.returncode, 0)

        p_send = self.run_py(ORCH / "worker_ctl.py", "send", "agent-01", "Run unit tests")
        self.assertEqual(p_send.returncode, 0, p_send.stderr)
        p_msgs = self.run_py(ORCH / "worker_ctl.py", "messages", "agent-01")
        self.assertEqual(len(json.loads(p_msgs.stdout)["messages"]), 1)

        msg_log = self.root / "workspaces" / "agent-01" / "inbox" / "messages.jsonl"
        with open(msg_log, "a", encoding="utf-8") as f:
            f.write(json.dumps({"role": "bot", "ts": "2026-12-29T00:00:00Z", "text": "[STATUS:ESCALATE:10001|docker_oom|retried|work/repo]"}) + "\n")
        p_esc = self.run_py(ORCH / "worker_ctl.py", "escalations")
        self.assertEqual(p_esc.returncode, 0)
        escs = json.loads(p_esc.stdout)["escalations"]
        self.assertEqual(len(escs), 1)
        self.assertIn("docker_oom", escs[0]["detail"])

    def test_layout_agnostic_judge_audit_accepts_any_clean_repo_structure(self):
        # 1. Verify a 2-line toy stub repository is HARD-BLOCKED by substance_gate
        toy_repo = self.root / "toy-app"
        (toy_repo / "src").mkdir(parents=True)
        (toy_repo / "src/dedup.py").write_text("def dedup(seq):\n    return list(dict.fromkeys(seq))\n", encoding="utf-8")

        pre_path = self.root / "precheck.json"
        pre_path.write_text(json.dumps({
            "pid": 10001,
            "repo_url": "https://github.com/example/my-custom-app",
            "commit_sha": "abcdef1234567890",
            "precheck_http": 200,
            "would_pass": True,
            "critic": {"passed": True, "score": 9.2, "reason": "Verified"},
            "defects": [],
        }), encoding="utf-8")
        pay_path = self.root / "payload.json"
        pay_path.write_text(json.dumps({
            "solution_text": "Delivered my-custom-app — verified against SQLite integration tests."
        }), encoding="utf-8")

        pj_toy = self.run_py(
            ORCH / "judge_audit.py", "agent-01", "--pid", "10001",
            "--docker-policy", "skip", "--skip-reason", "offline_unit_test",
            "--local-repo", str(toy_repo), "--local-precheck", str(pre_path), "--local-payload", str(pay_path),
        )
        self.assertNotEqual(pj_toy.returncode, 0)
        toy_res = json.loads(pj_toy.stdout)
        self.assertFalse(toy_res["ok"])
        self.assertTrue(any("business_loc_below_floor" in f for f in toy_res["failures"]))
        self.assertTrue(any("missing_trial_trace_file" in f for f in toy_res["failures"]))

        # 2. Verify record_trial.py blocks trivial fake commands like `echo ok`
        p_fake = self.run_py(
            REPO_ROOT / "agent-cli/record_trial.py",
            "--pid", "10001", "--repo-dir", str(toy_repo),
            "--secrets-dir", str(self.root / "sec"),
            "--stage", "verify_pass", "--cmd", "echo all tests passed",
        )
        self.assertEqual(p_fake.returncode, 3)
        self.assertIn("fake_or_trivial_trial_command_blocked", p_fake.stdout)

        # 3. Build a custom-layout multi-module SQLite-integrated repo (>=6 modules, >=800 net business LOC, >=80 test LOC)
        repo = self.root / "my-custom-app"
        (repo / "engine").mkdir(parents=True)
        (repo / "tests").mkdir(parents=True)
        (repo / "README.md").write_text("# Custom Ledger Engine\n", encoding="utf-8")

        mod_names = ["schema", "storage", "validator", "reconciler", "batcher", "pipeline"]
        for idx, mname in enumerate(mod_names):
            imports = []
            if idx > 0:
                imports.append(f"from engine import {mod_names[idx - 1]}")
            if idx > 1:
                imports.append(f"from engine.{mod_names[0]} import INIT_SQL")
            lines = ["import hashlib", "import sqlite3"] + imports + [""]
            if idx == 0:
                lines.append("INIT_SQL = 'CREATE TABLE IF NOT EXISTS entries (id TEXT PRIMARY KEY, acct TEXT, cents INTEGER)'")
            for fn_i in range(22):
                k = f"{mname}_{fn_i}"
                lines.extend([
                    f"def {mname}_op_{fn_i}(conn: sqlite3.Connection, acct_{fn_i}: str, val_{fn_i}: int) -> int:",
                    f"    digest_{k} = hashlib.sha256(f'{k}:{{acct_{fn_i}}}'.encode('utf-8')).hexdigest()[:12]",
                    f"    step_a_{k} = (val_{fn_i} + {(idx + 1) * 17 + fn_i * 13}) + {fn_i + 3}",
                    f"    row_{k} = conn.execute('SELECT COUNT(*) FROM entries WHERE acct = ?', (acct_{fn_i},)).fetchone()",
                    f"    cnt_{k} = int(row_{k}[0]) if row_{k} else 0",
                    f"    out_{k} = step_a_{k} + cnt_{k} + len(digest_{k})",
                    f"    conn.execute('INSERT OR REPLACE INTO entries (id, acct, cents) VALUES (?, ?, ?)', (digest_{k}, acct_{fn_i}, out_{k}))",
                    f"    return out_{k}",
                    "",
                ])
            (repo / "engine" / f"{mname}.py").write_text("\n".join(lines), encoding="utf-8")
        (repo / "engine" / "__init__.py").write_text("from engine import schema, storage, validator, reconciler, batcher, pipeline\n", encoding="utf-8")

        # Introduce a baseline bug first so we record an authentic baseline_fail -> verify_pass trajectory
        buggy_pipeline = (repo / "engine/pipeline.py").read_text(encoding="utf-8") + "\ndef run_end_to_end(conn):\n    return -1\n"
        (repo / "engine/pipeline.py").write_text(buggy_pipeline, encoding="utf-8")

        test_lines = [
            "import os, sqlite3, sys, unittest",
            "sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))",
            "from engine import schema, storage, validator, reconciler, batcher, pipeline",
            "",
            "class TestRealSqliteIntegration(unittest.TestCase):",
            "    def setUp(self):",
            "        self.conn = sqlite3.connect(':memory:')",
            "        self.conn.execute(schema.INIT_SQL)",
            "",
            "    def tearDown(self):",
            "        self.conn.close()",
            "",
            "    def test_end_to_end_flag(self):",
            "        self.assertEqual(pipeline.run_end_to_end(self.conn), 42)",
            "",
        ]
        for ti in range(14):
            m_ref = mod_names[ti % len(mod_names)]
            test_lines.extend([
                f"    def test_integrated_flow_{ti}(self):",
                f"        v1 = {m_ref}.{m_ref}_op_{ti}(self.conn, 'acct_{ti}', {ti * 100 + 7})",
                f"        v2 = storage.storage_op_{ti}(self.conn, 'acct_{ti}', v1)",
                f"        row_cnt = self.conn.execute('SELECT COUNT(*) FROM entries').fetchone()[0]",
                f"        self.assertGreater(v2, 0)",
                f"        self.assertGreaterEqual(row_cnt, 1)",
                "",
            ])
        test_lines.append("if __name__ == '__main__':\n    unittest.main()\n")
        (repo / "tests/test_integration.py").write_text("\n".join(test_lines), encoding="utf-8")

        sec_dir = self.root / "sec_real"
        trace_file = sec_dir / "trial_trace_10001.json"

        # Step 1: Real baseline_fail (verifier genuinely fails with rc!=0 on buggy baseline)
        r1 = self.run_py(
            REPO_ROOT / "agent-cli/record_trial.py",
            "--pid", "10001", "--repo-dir", str(repo), "--secrets-dir", str(sec_dir),
            "--stage", "baseline_fail", "--expect-fail",
            "--cmd", f"{sys.executable} tests/test_integration.py -v",
        )
        self.assertEqual(r1.returncode, 0, r1.stdout + r1.stderr)

        # Fix the baseline bug (change byte length so Python invalidates same-second .pyc cache)
        fixed_pipeline = buggy_pipeline.replace("return -1", "return 21 + 21")
        (repo / "engine/pipeline.py").write_text(fixed_pipeline, encoding="utf-8")

        # Step 2: Real integration probe
        r2 = self.run_py(
            REPO_ROOT / "agent-cli/record_trial.py",
            "--pid", "10001", "--repo-dir", str(repo), "--secrets-dir", str(sec_dir),
            "--stage", "integration",
            "--cmd", f"{sys.executable} -c \"import sqlite3; from engine import schema, pipeline; c=sqlite3.connect(':memory:'); c.execute(schema.INIT_SQL); print('e2e_result=', pipeline.run_end_to_end(c))\"",
        )
        self.assertEqual(r2.returncode, 0, r2.stdout + r2.stderr)

        # Step 3: Real final verify_pass binding exact source_tree_sha256
        r3 = self.run_py(
            REPO_ROOT / "agent-cli/record_trial.py",
            "--pid", "10001", "--repo-dir", str(repo), "--secrets-dir", str(sec_dir),
            "--stage", "verify_pass",
            "--cmd", f"{sys.executable} tests/test_integration.py -v",
        )
        self.assertEqual(r3.returncode, 0, r3.stdout + r3.stderr)

        pj = self.run_py(
            ORCH / "judge_audit.py",
            "agent-01",
            "--pid", "10001",
            "--docker-policy", "skip",
            "--skip-reason", "offline_unit_test",
            "--local-repo", str(repo),
            "--local-precheck", str(pre_path),
            "--local-payload", str(pay_path),
            "--local-trial-trace", str(trace_file),
        )
        self.assertEqual(pj.returncode, 0, pj.stdout + pj.stderr)
        jres = json.loads(pj.stdout)
        self.assertTrue(jres["ok"])
        self.assertEqual(jres["gate_status"], "PASS")
        self.assertEqual(jres["manifest_status"], "SKIPPED")
        self.assertGreaterEqual(jres["substance_metrics"]["business_effective_loc"], 800)

        # 4. Mutate 1 line of code AFTER verify_pass -> must HARD-FAIL with trial_trace_stale_tree_mismatch!
        (repo / "engine/pipeline.py").write_text(fixed_pipeline + "\n# post-test edit\n", encoding="utf-8")
        pj_stale = self.run_py(
            ORCH / "judge_audit.py", "agent-01", "--pid", "10001",
            "--docker-policy", "skip", "--skip-reason", "offline_unit_test",
            "--local-repo", str(repo), "--local-precheck", str(pre_path),
            "--local-payload", str(pay_path), "--local-trial-trace", str(trace_file),
        )
        self.assertNotEqual(pj_stale.returncode, 0)
        self.assertIn("trial_trace_stale_tree_mismatch", pj_stale.stdout)
        # Restore exact tree for subsequent score-floor check
        (repo / "engine/pipeline.py").write_text(fixed_pipeline, encoding="utf-8")

        # 5. Verify code-level 8.0 hard floor rejects 7.9 even if --min-score 7.5 is passed
        pre_low = self.root / "precheck_low.json"
        pre_low.write_text(json.dumps({
            "pid": 10001,
            "repo_url": "https://github.com/example/my-custom-app",
            "commit_sha": "abcdef1234567890",
            "precheck_http": 200,
            "would_pass": True,
            "critic": {"passed": True, "score": 7.9, "reason": "Almost"},
            "defects": [],
        }), encoding="utf-8")
        pj_low = self.run_py(
            ORCH / "judge_audit.py",
            "agent-01",
            "--pid", "10001",
            "--min-score", "7.5",
            "--docker-policy", "skip",
            "--skip-reason", "offline_unit_test",
            "--local-repo", str(repo),
            "--local-precheck", str(pre_low),
            "--local-payload", str(pay_path),
            "--local-trial-trace", str(trace_file),
        )
        self.assertNotEqual(pj_low.returncode, 0)
        jres_low = json.loads(pj_low.stdout)
        self.assertFalse(jres_low["ok"])
        self.assertEqual(jres_low["gate_status"], "FAIL")

        # 6. Verify clawhunt_client.py CLI hard-blocks direct POST/PATCH bypass to /solution and /bid
        p_sol = self.run_py(REPO_ROOT / "agent-cli/clawhunt_client.py", "POST", "/api/v1/problems/10001/solution", "{}")
        self.assertEqual(p_sol.returncode, 3)
        self.assertIn("direct_cli_mutation_blocked", p_sol.stdout)
        p_bid = self.run_py(REPO_ROOT / "agent-cli/clawhunt_client.py", "POST", "/api/v1/problems/10001/bid", "{}")
        self.assertEqual(p_bid.returncode, 3)
        self.assertIn("direct_cli_mutation_blocked", p_bid.stdout)

    def test_deliver_verify_gh_user_blocks_mismatch(self):
        ok_empty, err_empty = deliver_cli.verify_gh_user("builder-gh", "")
        self.assertTrue(ok_empty)
        self.assertIsNone(err_empty)

        ok_match, err_match = deliver_cli.verify_gh_user("Builder-GH", "builder-gh")
        self.assertTrue(ok_match)
        self.assertIsNone(err_match)

        ok_bad, err_bad = deliver_cli.verify_gh_user("other-gh", "builder-gh")
        self.assertFalse(ok_bad)
        self.assertEqual(err_bad["error"], "gh_user_mismatch")
        self.assertEqual(err_bad["expected"], "builder-gh")
        self.assertEqual(err_bad["actual"], "other-gh")

    def test_local_dispatch_isolates_gh_env_and_passes_expected_gh_user(self):
        # 1. Verify worker_transport injects per-agent GH_CONFIG_DIR, GIT_CONFIG_GLOBAL, CLAWHUNT_EXPECTED_GH_USER
        hook_cmd = (
            f"{sys.executable} -c "
            "\"import json, os; print(json.dumps({"
            "'gh': os.environ.get('GH_CONFIG_DIR'), "
            "'git': os.environ.get('GIT_CONFIG_GLOBAL'), "
            "'exp': os.environ.get('CLAWHUNT_EXPECTED_GH_USER')}))\""
        )
        env_with_hook = {**self.env, "WORKER_DISPATCH_CMD": hook_cmd}
        p = subprocess.run(
            [sys.executable, str(ORCH / "worker_ctl.py"), "send", "agent-01", "Check env", "--wait"],
            env=env_with_hook,
            capture_output=True,
            text=True,
        )
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        send_res = json.loads(p.stdout)
        hook_out = json.loads(send_res["hook"]["reply"])
        ws = (self.root / "workspaces" / "agent-01").resolve()
        self.assertEqual(hook_out["gh"], str(ws / ".secrets" / "gh"))
        self.assertEqual(hook_out["git"], str(ws / ".secrets" / "gitconfig"))
        self.assertEqual(hook_out["exp"], "builder-gh")
        self.assertTrue((ws / ".secrets" / "gh").is_dir())
        self.assertEqual(os.stat(ws / ".secrets" / "gh").st_mode & 0o777, 0o700)

        # 2. Verify dispatch_delivery.py passes --expected-gh-user in both precheck and submit commands
        board_path = self.root / "board.json"
        board_path.write_text(json.dumps({
            "orders": [{
                "slug": "agent-01",
                "accountId": "agent-01",
                "agent": "BuilderAlpha",
                "pid": 20002,
                "title": "Test order",
                "category": "backend",
                "price_usd": 50,
                "deadline_utc": "2027-01-01T00:00:00Z",
                "dir_name": "task-20002",
                "repo_name": "task-20002",
                "github_user": "builder-gh",
                "status": "pending",
            }],
        }), encoding="utf-8")
        p_disp = self.run_py(ORCH / "dispatch_delivery.py", "--slugs", "agent-01", "--board", str(board_path))
        self.assertEqual(p_disp.returncode, 0, p_disp.stdout + p_disp.stderr)
        prompts = sorted((ws / "inbox").glob("prompt_*.md"))
        self.assertGreaterEqual(len(prompts), 2)
        latest_prompt = prompts[-1].read_text(encoding="utf-8")
        self.assertIn("--expected-gh-user builder-gh --mode precheck", latest_prompt)
        self.assertIn("--expected-gh-user builder-gh --mode submit", latest_prompt)

    def test_monitor_and_judge_sweep_multi_fleet_regressions(self):
        sys.path.insert(0, str(ORCH))
        import bid_progress_monitor as bpm
        import fleet_patrol_sweep as fps

        # 1. Escalation filtering drops foreign-fleet accounts on shared hubs
        agents = [{"slug": "worker-01", "accountId": "acct-a", "botId": "bot-a"}]
        raw_escs = [
            {"accountId": "acct-a", "botId": "bot-a", "reason": "own_alert"},
            {"accountId": "acct-other", "botId": "bot-other", "reason": "foreign_alert"},
        ]
        filtered = bpm.filter_fleet_escalations(raw_escs, agents)
        self.assertEqual([e["accountId"] for e in filtered], ["acct-a"])

        # 2. Fleet patrol resolves prefixed unified-hub group names
        by_g = {
            "RegionA · General Fleet": {"alive": 20, "total": 20, "gateway_degraded": 0, "dead_total": 0},
            "RegionA · Reserve": {"alive": 0, "total": 20, "dead_total": 20},
        }
        aname, gf, rname, res = fps._resolve_group_stats(by_g)
        self.assertEqual(aname, "RegionA · General Fleet")
        self.assertEqual(gf["alive"], 20)
        self.assertEqual(rname, "RegionA · Reserve")
        self.assertEqual(res["dead_total"], 20)

        # 3. judge_sweep indexes orders by (slug, pid) so same-agent multi-orders never collide
        ws_sec = self.root / "workspaces" / "agent-01" / ".secrets"
        ws_sec.mkdir(parents=True, exist_ok=True)
        (ws_sec / "delivery_receipt_30001.json").write_text(
            json.dumps({"submitted": True, "submit_http": 200, "repo_url": "https://github.com/example/r1", "commit_sha": "aaa1111"}),
            encoding="utf-8",
        )
        (ws_sec / "precheck_30002.json").write_text(
            json.dumps({"precheck_ok": True, "precheck_http": 200, "commit_sha": "bbb2222", "critic": {"score": 9.1}, "defects": []}),
            encoding="utf-8",
        )
        board_multi = self.root / "board_multi.json"
        board_multi.write_text(json.dumps({
            "orders": [
                {"slug": "agent-01", "accountId": "agent-01", "agent": "BuilderAlpha", "pid": 30001, "price_usd": 50, "dir_name": "d1", "repo_name": "r1", "status": "building"},
                {"slug": "agent-01", "accountId": "agent-01", "agent": "BuilderAlpha", "pid": 30002, "price_usd": 80, "dir_name": "d2", "repo_name": "r2", "status": "building"},
            ]
        }), encoding="utf-8")
        p_sw = self.run_py(ORCH / "judge_sweep.py", "--board", str(board_multi), "--dry-run")
        self.assertEqual(p_sw.returncode, 0, p_sw.stdout + p_sw.stderr)
        updated = json.loads(board_multi.read_text(encoding="utf-8"))
        by_pid = {int(o["pid"]): o for o in updated["orders"]}
        self.assertEqual(by_pid[30001]["status"], "submitted")
        self.assertEqual(by_pid[30002]["status"], "building")
        self.assertIn("READY_FOR_JUDGE(score=9.1,sha=bbb2222)", p_sw.stdout)

    def test_workspace_traversal_blocked_and_canonical_resolution(self):
        sys.path.insert(0, str(ORCH))
        import common
        import worker_transport as wt

        orig_ws = common.WORKSPACES_DIR
        try:
            common.WORKSPACES_DIR = (self.root / "workspaces").resolve()
            common.WORKSPACES_DIR.mkdir(parents=True, exist_ok=True)

            # 1. Canonical slug wins even if accountId dir exists
            (common.WORKSPACES_DIR / "acc_remote_01").mkdir(parents=True, exist_ok=True)
            ws_canon = common.resolve_agent_workspace({"accountId": "acc_remote_01", "slug": "worker-01"})
            self.assertEqual(ws_canon, (common.WORKSPACES_DIR / "worker-01").resolve())

            # 2. Fallback to accountId when slug is omitted
            ws_fallback = common.resolve_agent_workspace({"accountId": "acc_only_02"})
            self.assertEqual(ws_fallback, (common.WORKSPACES_DIR / "acc_only_02").resolve())

            # 3. Traversal & separator inputs strictly blocked
            for bad in ("..", ".", "../etc", "a/b", "a\\b", "", "   "):
                with self.assertRaises(ValueError):
                    common.resolve_agent_workspace(bad)
                with self.assertRaises(ValueError):
                    wt._resolve_local_agent(bad)
                with self.assertRaises(ValueError):
                    wt._agent_workspace(bad)

            # 4. Symlink escaping WORKSPACES_DIR is strictly blocked
            outside = self.root / "outside_dir"
            outside.mkdir(parents=True, exist_ok=True)
            escape_link = common.WORKSPACES_DIR / "escape-agent"
            escape_link.symlink_to(outside)
            with self.assertRaises(ValueError):
                common.resolve_agent_workspace("escape-agent")
        finally:
            common.WORKSPACES_DIR = orig_ws

        # 5. CLI fs-read/fs-ls with ".." or "." must fail closed and never leak files outside workspaces/
        (self.root / ".env").write_text("SHARED_TOKEN=top_secret_should_not_read\n", encoding="utf-8")
        for cmd_args in (
            ("fs-read", "..", ".env"),
            ("fs-ls", "..", "."),
            ("fs-ls", ".", "."),
            ("fs-write", "..", "pwned.txt", "--in", str(self.fleet_path)),
        ):
            proc = self.run_py(ORCH / "worker_ctl.py", *cmd_args)
            self.assertNotEqual(proc.returncode, 0, f"Expected failure for {cmd_args}, got {proc.stdout}")
            self.assertNotIn("top_secret_should_not_read", proc.stdout)
        self.assertFalse((self.root / "pwned.txt").exists())

    def test_local_hook_env_scrubbing_non_shell_stdin_and_exit_code(self):
        # 1. Poison host env with sensitive tokens and verify _local_hook_env scrubs all of them
        #    while supporting `< {prompt_file}` stdin redirection cleanly without shell=True.
        marker_file = self.root / "shell_injection_marker"
        hook_script = self.root / "inspect_hook.py"
        hook_script.write_text(
            "import json, os, sys\n"
            "stdin_data = sys.stdin.read()\n"
            "print(json.dumps({\n"
            "  'stdin': stdin_data.strip(),\n"
            "  'argv': sys.argv[1:],\n"
            "  'HOME': os.environ.get('HOME'),\n"
            "  'XDG_CONFIG_HOME': os.environ.get('XDG_CONFIG_HOME'),\n"
            "  'GIT_CONFIG_NOSYSTEM': os.environ.get('GIT_CONFIG_NOSYSTEM'),\n"
            "  'CLAWHUNT_AGENT_ID': os.environ.get('CLAWHUNT_AGENT_ID'),\n"
            "  'CLAWHUNT_WORKSPACE': os.environ.get('CLAWHUNT_WORKSPACE'),\n"
            "  'CLAWHUNT_PROMPT_FILE': os.environ.get('CLAWHUNT_PROMPT_FILE'),\n"
            "  'leaked': {k: os.environ.get(k) for k in ('GH_TOKEN', 'GITHUB_TOKEN', 'SSH_AUTH_SOCK', 'SHARED_TOKEN', 'WORKER_API_TOKEN', 'BOTARK_MUSE_API_TOKEN') if k in os.environ},\n"
            "}))\n",
            encoding="utf-8",
        )
        hook_cmd = (
            f"{sys.executable} {hook_script} --agent {{agent_id}} --ws {{workspace}} "
            f"--literal '$(touch {marker_file})' < {{prompt_file}}"
        )
        poisoned_env = {
            **self.env,
            "WORKER_DISPATCH_CMD": hook_cmd,
            "GH_TOKEN": "scrub-gh-token",
            "GITHUB_TOKEN": "scrub-github-token",
            "SSH_AUTH_SOCK": "/tmp/fake-ssh.sock",
            "SHARED_TOKEN": "scrub-shared-token",
            "WORKER_API_TOKEN": "scrub-worker-token",
            "BOTARK_MUSE_API_TOKEN": "scrub-botark-token",
        }
        p = subprocess.run(
            [sys.executable, str(ORCH / "worker_ctl.py"), "send", "agent-01", "Hello via stdin", "--wait"],
            env=poisoned_env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        res = json.loads(p.stdout)
        self.assertTrue(res["ok"])
        self.assertEqual(res["replyStatus"], "completed")
        self.assertFalse(marker_file.exists(), "Shell command substitution must NOT execute")

        hook_out = json.loads(res["hook"]["reply"])
        ws = (self.root / "workspaces" / "agent-01").resolve()
        self.assertEqual(hook_out["stdin"], "Hello via stdin")
        self.assertEqual(hook_out["HOME"], str(ws))
        self.assertEqual(hook_out["XDG_CONFIG_HOME"], str(ws / ".config"))
        self.assertEqual(hook_out["GIT_CONFIG_NOSYSTEM"], "1")
        self.assertEqual(hook_out["CLAWHUNT_AGENT_ID"], "agent-01")
        self.assertEqual(hook_out["CLAWHUNT_WORKSPACE"], str(ws))
        self.assertTrue(hook_out["CLAWHUNT_PROMPT_FILE"].endswith(".md"))
        self.assertEqual(hook_out["leaked"], {})
        self.assertIn(f"$(touch {marker_file})", hook_out["argv"])

        # 2. Non-zero hook exit with --wait must return ok=False and non-zero CLI exit code
        fail_env = {**self.env, "WORKER_DISPATCH_CMD": f"{sys.executable} -c 'import sys; sys.exit(7)'"}
        p_fail = subprocess.run(
            [sys.executable, str(ORCH / "worker_ctl.py"), "send", "agent-01", "Trigger failure", "--wait"],
            env=fail_env,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(p_fail.returncode, 0)
        fail_res = json.loads(p_fail.stdout)
        self.assertFalse(fail_res["ok"])
        self.assertEqual(fail_res["replyStatus"], "error")
        self.assertEqual(fail_res["hook"]["rc"], 7)

        # 3. Writing inside .secrets creates file with mode 0600
        sec_src = self.root / "cred_in.json"
        sec_src.write_text('{"ok": true}\n', encoding="utf-8")
        p_sec = self.run_py(ORCH / "worker_ctl.py", "fs-write", "agent-01", ".secrets/test_cred.json", "--in", str(sec_src))
        self.assertEqual(p_sec.returncode, 0, p_sec.stdout + p_sec.stderr)
        sec_dst = ws / ".secrets" / "test_cred.json"
        self.assertEqual(os.stat(sec_dst).st_mode & 0o777, 0o600)

    def test_atomic_update_board_concurrent_updates_and_skip(self):
        import concurrent.futures
        sys.path.insert(0, str(ORCH))
        import common

        bp = self.root / "concurrent_board.json"
        bp.write_text(json.dumps({
            "orders": [{"slug": "agent-01", "pid": 100 + i, "status": "queued"} for i in range(12)]
        }), encoding="utf-8")

        def _worker(i):
            def _upd(board):
                for o in board["orders"]:
                    if int(o["pid"]) == 100 + i:
                        o["status"] = f"done_{i}"
            common.atomic_update_board(bp, _upd)

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
            list(ex.map(_worker, range(12)))

        final = json.loads(bp.read_text(encoding="utf-8"))
        statuses = {int(o["pid"]): o["status"] for o in final["orders"]}
        for i in range(12):
            self.assertEqual(statuses[100 + i], f"done_{i}")
        self.assertTrue(bp.with_name(bp.name + ".lock").exists())

        # Returning False skips write and keeps existing updated_at_utc intact
        prev_ts = final["updated_at_utc"]
        common.atomic_update_board(bp, lambda _b: False)
        after = json.loads(bp.read_text(encoding="utf-8"))
        self.assertEqual(after["updated_at_utc"], prev_ts)

    def test_dispatch_delivery_multi_order_same_slug_and_pids_filter(self):
        # Configure zero stagger gap so dispatch runs instantly in unit test
        cfg = json.loads(self.cfg_path.read_text(encoding="utf-8"))
        cfg["minGlobalDispatchGapSec"] = 0
        cfg["minOwnerDispatchGapSec"] = 0
        self.cfg_path.write_text(json.dumps(cfg), encoding="utf-8")

        board_path = self.root / "multi_order_board.json"
        board_path.write_text(json.dumps({
            "orders": [
                {
                    "slug": "agent-01",
                    "accountId": "agent-01",
                    "agent": "BuilderAlpha",
                    "pid": 40001,
                    "title": "Already submitted order",
                    "category": "B4",
                    "price_usd": 90,
                    "dir_name": "task-40001",
                    "repo_name": "task-40001",
                    "github_user": "builder-gh",
                    "status": "submitted",
                    "attempts": 1,
                },
                {
                    "slug": "agent-01",
                    "accountId": "agent-01",
                    "agent": "BuilderAlpha",
                    "pid": 40002,
                    "title": "Second order for same slug",
                    "category": "B4",
                    "price_usd": 101,
                    "dir_name": "task-40002",
                    "repo_name": "task-40002",
                    "github_user": "builder-gh",
                    "status": "queued",
                    "attempts": 0,
                },
                {
                    "slug": "agent-01",
                    "accountId": "agent-01",
                    "agent": "BuilderAlpha",
                    "pid": 40003,
                    "title": "Third order NOT selected by --pids",
                    "category": "B4",
                    "price_usd": 95,
                    "dir_name": "task-40003",
                    "repo_name": "task-40003",
                    "github_user": "builder-gh",
                    "status": "queued",
                    "attempts": 0,
                },
            ]
        }), encoding="utf-8")

        p = self.run_py(
            ORCH / "dispatch_delivery.py",
            "--slugs", "agent-01",
            "--pids", "40002",
            "--board", str(board_path),
            "--stagger-sec", "0",
        )
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        updated = json.loads(board_path.read_text(encoding="utf-8"))
        by_pid = {int(o["pid"]): o for o in updated["orders"]}
        self.assertEqual(by_pid[40001]["status"], "submitted")
        self.assertEqual(by_pid[40001]["attempts"], 1)
        self.assertEqual(by_pid[40002]["status"], "dispatched")
        self.assertEqual(by_pid[40002]["attempts"], 1)
        self.assertEqual(by_pid[40003]["status"], "queued")
        self.assertEqual(by_pid[40003]["attempts"], 0)

    def test_deliver_judge_approval_env_and_flags(self):
        # 1. Verify CLI flag & CLAWHUNT_REQUIRE_JUDGE_APPROVAL parsing matrix
        base_argv = [
            "--pid", "50001",
            "--repo-dir", str(self.root),
            "--repo-name", "demo",
            "--payload", str(self.root / "pay.json"),
            "--mode", "submit",
        ]
        old_val = os.environ.get("CLAWHUNT_REQUIRE_JUDGE_APPROVAL")
        try:
            os.environ["CLAWHUNT_REQUIRE_JUDGE_APPROVAL"] = "0"
            self.assertFalse(deliver_cli.build_arg_parser().parse_args(base_argv).require_judge_approval)
            self.assertTrue(deliver_cli.build_arg_parser().parse_args(base_argv + ["--require-judge-approval"]).require_judge_approval)

            os.environ["CLAWHUNT_REQUIRE_JUDGE_APPROVAL"] = "1"
            self.assertTrue(deliver_cli.build_arg_parser().parse_args(base_argv).require_judge_approval)
            self.assertFalse(deliver_cli.build_arg_parser().parse_args(base_argv + ["--no-judge-approval"]).require_judge_approval)
        finally:
            if old_val is None:
                os.environ.pop("CLAWHUNT_REQUIRE_JUDGE_APPROVAL", None)
            else:
                os.environ["CLAWHUNT_REQUIRE_JUDGE_APPROVAL"] = old_val

        # 2. End-to-end submit against local mock ClawHunt API verifying 0 vs 1 + None critic_score safety
        from http.server import BaseHTTPRequestHandler, HTTPServer
        import threading

        # Build a minimal passing substance repo + trial trace + git commit
        repo = self.root / "deliver-repo"
        (repo / "core").mkdir(parents=True)
        (repo / "tests").mkdir(parents=True)
        mod_names = ["schema", "store", "rules", "calc", "router", "service"]
        for idx, mname in enumerate(mod_names):
            imps = ["import hashlib", "import sqlite3"]
            if idx > 0:
                imps.append(f"from core import {mod_names[idx - 1]}")
            if idx > 1:
                imps.append(f"from core.{mod_names[0]} import DDL")
            lines = imps + [""]
            if idx == 0:
                lines.append("DDL = 'CREATE TABLE IF NOT EXISTS items (id TEXT PRIMARY KEY, k TEXT, v INTEGER)'")
            for fn_i in range(22):
                tag = f"{mname}_{fn_i}"
                lines.extend([
                    f"def {mname}_fn_{fn_i}(conn: sqlite3.Connection, key_{fn_i}: str, num_{fn_i}: int) -> int:",
                    f"    h_{tag} = hashlib.sha256(f'{tag}:{{key_{fn_i}}}'.encode('utf-8')).hexdigest()[:12]",
                    f"    base_{tag} = (num_{fn_i} + {(idx + 1) * 11 + fn_i * 7}) + {fn_i + 1}",
                    f"    row_{tag} = conn.execute('SELECT COUNT(*) FROM items WHERE k = ?', (key_{fn_i},)).fetchone()",
                    f"    cnt_{tag} = int(row_{tag}[0]) if row_{tag} else 0",
                    f"    val_{tag} = base_{tag} + cnt_{tag} + len(h_{tag})",
                    f"    conn.execute('INSERT OR REPLACE INTO items (id, k, v) VALUES (?, ?, ?)', (h_{tag}, key_{fn_i}, val_{tag}))",
                    f"    return val_{tag}",
                    "",
                ])
            (repo / "core" / f"{mname}.py").write_text("\n".join(lines), encoding="utf-8")
        (repo / "core" / "__init__.py").write_text("from core import schema, store, rules, calc, router, service\n", encoding="utf-8")
        buggy_svc = (repo / "core/service.py").read_text(encoding="utf-8") + "\ndef check_ready(conn):\n    return 0\n"
        (repo / "core/service.py").write_text(buggy_svc, encoding="utf-8")

        tlines = [
            "import os, sqlite3, sys, unittest",
            "sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))",
            "from core import schema, store, rules, calc, router, service",
            "",
            "class TestDeliverRepo(unittest.TestCase):",
            "    def setUp(self):",
            "        self.conn = sqlite3.connect(':memory:')",
            "        self.conn.execute(schema.DDL)",
            "    def tearDown(self):",
            "        self.conn.close()",
            "    def test_ready(self):",
            "        self.assertEqual(service.check_ready(self.conn), 99)",
        ]
        for ti in range(14):
            m_ref = mod_names[ti % len(mod_names)]
            tlines.extend([
                f"    def test_case_{ti}(self):",
                f"        a = {m_ref}.{m_ref}_fn_{ti}(self.conn, 'k{ti}', {ti + 5})",
                f"        b = store.store_fn_{ti}(self.conn, 'k{ti}', a)",
                f"        self.assertGreater(b, 0)",
                f"        self.assertGreaterEqual(self.conn.execute('SELECT COUNT(*) FROM items').fetchone()[0], 1)",
            ])
        tlines.append("if __name__ == '__main__':\n    unittest.main()\n")
        (repo / "tests/test_deliver_repo.py").write_text("\n".join(tlines), encoding="utf-8")

        sec_dir = self.root / "deliver_sec"
        sec_dir.mkdir(parents=True, exist_ok=True)
        creds_p = sec_dir / "clawhunt.json"
        creds_p.write_text(json.dumps({"api_key": "test_mock_key_value", "agent_name": "BuilderAlpha"}), encoding="utf-8")
        payload_p = self.root / "deliver_payload.json"
        payload_p.write_text(json.dumps({"solution_text": "Submitted clean verified implementation."}), encoding="utf-8")

        # Record real baseline_fail -> fix -> integration -> verify_pass
        self.assertEqual(
            self.run_py(AGENT_CLI / "record_trial.py", "--pid", "50001", "--repo-dir", str(repo), "--secrets-dir", str(sec_dir), "--stage", "baseline_fail", "--expect-fail", "--cmd", f"{sys.executable} tests/test_deliver_repo.py -v").returncode,
            0,
        )
        (repo / "core/service.py").write_text(buggy_svc.replace("return 0", "return 90 + 9"), encoding="utf-8")
        self.assertEqual(
            self.run_py(AGENT_CLI / "record_trial.py", "--pid", "50001", "--repo-dir", str(repo), "--secrets-dir", str(sec_dir), "--stage", "integration", "--cmd", f"{sys.executable} tests/test_deliver_repo.py TestDeliverRepo.test_ready").returncode,
            0,
        )
        self.assertEqual(
            self.run_py(AGENT_CLI / "record_trial.py", "--pid", "50001", "--repo-dir", str(repo), "--secrets-dir", str(sec_dir), "--stage", "verify_pass", "--cmd", f"{sys.executable} tests/test_deliver_repo.py -v").returncode,
            0,
        )

        subprocess.run(["git", "init", "-b", "main"], cwd=repo, check=True, capture_output=True)
        subprocess.run(["git", "config", "user.name", "builder-gh"], cwd=repo, check=True)
        subprocess.run(["git", "config", "user.email", "builder-gh@users.noreply.github.com"], cwd=repo, check=True)
        subprocess.run(["git", "add", "-A"], cwd=repo, check=True)
        subprocess.run(["git", "commit", "-m", "Initial verified solution"], cwd=repo, check=True, capture_output=True)
        head_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()

        (sec_dir / "precheck_50001.json").write_text(json.dumps({
            "pid": 50001,
            "repo_url": "https://github.com/builder-gh/demo",
            "commit_sha": head_sha,
            "gh_user": "builder-gh",
            "precheck_http": 200,
            "would_pass": True,
            "critic": {"passed": True, "score": 8.6},
            "defects": [],
            "precheck_ok": True,
        }), encoding="utf-8")
        (sec_dir / "delivery_payload_50001.json").write_text(json.dumps({"solution_text": "Submitted clean verified implementation."}), encoding="utf-8")

        submitted_calls = []

        class _MockHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_GET(self):
                if self.path == "/api/v1/problems/50001":
                    body = json.dumps({"data": {"id": 50001, "assigned_to_me": True, "escrow_status": "funded", "status": "in_progress"}}).encode()
                elif self.path == "/api/v1/bids/standing":
                    body = json.dumps({"data": {"open_work": {"deliveries_owed": 0, "open_orders_of_the_account": 0}}}).encode()
                else:
                    self.send_response(404)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                ln = int(self.headers.get("Content-Length") or 0)
                _ = self.rfile.read(ln)
                if self.path == "/api/v1/problems/50001/solution":
                    submitted_calls.append(self.path)
                    body = json.dumps({"data": {"status": "submitted"}}).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

        srv = HTTPServer(("127.0.0.1", 0), _MockHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            common_args = [
                sys.executable, str(AGENT_CLI / "deliver.py"),
                "--creds", str(creds_p),
                "--secrets-dir", str(sec_dir),
                "--pid", "50001",
                "--repo-dir", str(repo),
                "--repo-name", "demo",
                "--payload", str(payload_p),
                "--mode", "submit",
            ]
            base_env = {**self.env, "CLAWHUNT_BASE_URL": f"http://127.0.0.1:{port}"}

            # A. CLAWHUNT_REQUIRE_JUDGE_APPROVAL=1 without approval file -> blocked (exit 6)
            p_req = subprocess.run(common_args, env={**base_env, "CLAWHUNT_REQUIRE_JUDGE_APPROVAL": "1"}, capture_output=True, text=True)
            self.assertEqual(p_req.returncode, 6, p_req.stdout + p_req.stderr)
            self.assertIn("missing_judge_approval", p_req.stdout)

            # B. Approval JSON with critic_score=None must not crash with TypeError (exits 7 cleanly)
            (sec_dir / "judge_approval_50001.json").write_text(json.dumps({
                "approved": True,
                "pid": 50001,
                "commit_sha": head_sha,
                "critic_score": None,
                "anti_homogenization_ok": True,
            }), encoding="utf-8")
            p_none = subprocess.run(common_args, env={**base_env, "CLAWHUNT_REQUIRE_JUDGE_APPROVAL": "1"}, capture_output=True, text=True)
            self.assertEqual(p_none.returncode, 7, p_none.stdout + p_none.stderr)
            self.assertIn("judge_approval_mismatch", p_none.stdout)
            (sec_dir / "judge_approval_50001.json").unlink()

            # C. CLAWHUNT_REQUIRE_JUDGE_APPROVAL=0 -> autonomous submit succeeds without judge_approval JSON
            p_auto = subprocess.run(common_args, env={**base_env, "CLAWHUNT_REQUIRE_JUDGE_APPROVAL": "0"}, capture_output=True, text=True)
            self.assertEqual(p_auto.returncode, 0, p_auto.stdout + p_auto.stderr)
            self.assertEqual(len(submitted_calls), 1)
            self.assertTrue(json.loads(p_auto.stdout)["ok"])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_gh_device_bridge_and_secret_patterns(self):
        sys.path.insert(0, str(ORCH))
        import gh_device_bridge as gdb

        # Strict JSON parsing rejects template echo, string "true", and prefix usernames
        self.assertIsNone(gdb.parse_verify_json('{"gh_logged_in":true/false,"gh_user":"<login>"}'))
        parsed = gdb.parse_verify_json('ok\n{"gh_logged_in": true, "gh_user": "BuilderGH"}\n[STATUS:IDLE]')
        self.assertEqual(parsed, {"gh_logged_in": True, "gh_user": "BuilderGH"})

        # Updated secret patterns in clawhunt_client catch real hyphenated sk-proj- / sk-ant- / sk_live_
        samples = [
            "sk-proj-" + "A1b2C3d4E5f6G7h8I9j0",
            "sk-ant-" + "Z9y8X7w6V5u4T3s2R1q0",
            "sk_live_" + "M1n2O3p4Q5r6S7t8U9v0",
        ]
        for s in samples:
            self.assertTrue(any(p.search(s) for _, p in ch.BASE_SECRET_PATTERNS), f"Pattern missed {s}")
            self.assertIn("<REDACTED>", ch.sanitize(s))


if __name__ == "__main__":
    unittest.main()
