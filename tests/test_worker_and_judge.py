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


if __name__ == "__main__":
    unittest.main()
