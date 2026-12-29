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
        # Deliberately custom, minimal repository layout (NO Harbor/solution/audit conventions!)
        repo = self.root / "my-custom-app"
        (repo / "src").mkdir(parents=True)
        (repo / "README.md").write_text("# My Custom App — Built My Way\n- **Feature**: fast queue deduplication.\n", encoding="utf-8")
        (repo / "src/dedup.py").write_text("def dedup(seq):\n    return list(dict.fromkeys(seq))\n", encoding="utf-8")

        pre_path = self.root / "precheck.json"
        pre_path.write_text(json.dumps({
            "pid": 10001,
            "repo_url": "https://github.com/example/my-custom-app",
            "commit_sha": "abcdef1234567890",
            "precheck_http": 200,
            "would_pass": True,
            "critic": {"passed": True, "score": 9.0, "reason": "Verified"},
            "defects": [],
        }), encoding="utf-8")
        pay_path = self.root / "payload.json"
        pay_path.write_text(json.dumps({
            "solution_text": "Delivered my-custom-app — all unit tests pass locally."
        }), encoding="utf-8")

        pj = self.run_py(
            ORCH / "judge_audit.py",
            "agent-01",
            "--pid", "10001",
            "--docker-policy", "skip",
            "--skip-reason", "offline_unit_test",
            "--local-repo", str(repo),
            "--local-precheck", str(pre_path),
            "--local-payload", str(pay_path),
        )
        self.assertEqual(pj.returncode, 0, pj.stdout + pj.stderr)
        jres = json.loads(pj.stdout)
        self.assertTrue(jres["ok"])
        self.assertEqual(jres["gate_status"], "PASS")
        self.assertEqual(jres["manifest_status"], "SKIPPED")


if __name__ == "__main__":
    unittest.main()
