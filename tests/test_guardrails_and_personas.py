#!/usr/bin/env python3
"""Unit tests verifying style-neutral guardrails, operational slots, and validators."""
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
ORCH = REPO_ROOT / "orchestrator"


def make_freeform_bid(pid: int, amount: int = 8500, topic: str = "queue worker"):
    """Intentionally uses natural markdown style (em-dash, bold bullets, concise prose, no parenthesized dir)
    to prove guardrails impose ZERO writing/style restrictions."""
    return {
        "pid": pid,
        "amount": amount,
        "est": "36 hours",
        "message": f"I can build the {topic} — clean architecture, full tests, and reproducible docs within 36 hours.",
        "proposal": (
            f"## Plan for {topic}\n"
            f"- **Approach**: Implement an isolated {topic} with deterministic tests and clear CLI ergonomics.\n"
            f"- **Verification**: Run unit and integration tests locally and document every command.\n"
            f"- **Delivery**: Push clean git history with MIT license and reproducible setup.\n"
            f"Timeline: 36h total -> Day 1 core implementation, Day 2 edge-case testing and documentation."
        ),
        "scope": {
            "deliverables": f"Working {topic} codebase with automated tests and documentation.",
            "format": "Public GitHub repository.",
            "exclusions": "No managed cloud hosting.",
            "materials": "Synthetic local fixtures.",
            "timeline": "36 hours.",
            "evidence": "Automated test output logs.",
            "revisions": 2,
        },
    }


class TestStyleNeutralGuardrails(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory(prefix="ch_test_guard_")
        self.root = pathlib.Path(self.td.name)
        self.fleet_path = self.root / "fleet.json"
        self.fleet_path.write_text(json.dumps({
            "groups": [{"id": "code", "name": "Code Squad"}],
            "agents": [
                {"accountId": "agent-alpha", "slug": "agent-alpha", "name": "AlphaBot", "group": "code", "github_user": "alpha-dev-gh"},
                {"accountId": "agent-beta", "slug": "agent-beta", "name": "BetaBot", "group": "code", "github_user": "beta-dev-gh"},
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
            "forbiddenHosts": ["proxy-hub"],
            "forbiddenProxyPortPrefixes": [":200"],
            "maxCrossAccountSimilarity": 0.35,
            "minGlobalDispatchGapSec": 5,
            "minOwnerDispatchGapSec": 10,
            "extraScanPatterns": [],
            "forbiddenIdentityTokens": ["secret-internal-slug"],
        }), encoding="utf-8")
        self.env = {
            **os.environ,
            "GUARDRAILS_CONFIG": str(self.cfg_path),
            "CLAWHUNT_FLEET_FILE": str(self.fleet_path),
            "GUARDRAILS_MIRROR_SHARED_HUB": "0",
            "WORKER_TRANSPORT": "local",
            "CLAWHUNT_WORKSPACES_DIR": str(self.root / "workspaces"),
        }

    def tearDown(self):
        self.td.cleanup()

    def run_py(self, script: pathlib.Path, *args):
        return subprocess.run([sys.executable, str(script), *args], env=self.env, capture_output=True, text=True)

    def test_slots_sync_is_purely_operational_without_style_fields(self):
        p = self.run_py(ORCH / "personas.py", "sync")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(json.loads(p.stdout)["total"], 2)

        sh = self.run_py(ORCH / "personas.py", "show", "agent-alpha")
        self.assertEqual(sh.returncode, 0)
        slot = json.loads(sh.stdout)
        self.assertIn("cronOffsetMin", slot)
        self.assertIn("priceBandMin", slot)
        for forbidden_style_key in ("tone", "openingAngle", "dirConvention", "commitStyle", "commitCadence", "auditDir"):
            self.assertNotIn(forbidden_style_key, slot)

    def test_claim_lock_conflict_and_release(self):
        p1 = self.run_py(ORCH / "guardrails.py", "claim", "task-100", "--owner", "agent-alpha", "--ttl-min", "30")
        self.assertEqual(p1.returncode, 0)
        p2 = self.run_py(ORCH / "guardrails.py", "claim", "task-100", "--owner", "agent-beta", "--ttl-min", "30")
        self.assertEqual(p2.returncode, 2)
        self.assertEqual(json.loads(p2.stdout)["code"], "already_claimed")

        p3 = self.run_py(ORCH / "guardrails.py", "release", "task-100", "--status", "released")
        self.assertEqual(p3.returncode, 0)
        p4 = self.run_py(ORCH / "guardrails.py", "claim", "task-100", "--owner", "agent-beta")
        self.assertEqual(p4.returncode, 0)

    def test_owner_aware_scan_detects_sibling_leak(self):
        sample = self.root / "leak.txt"
        sample.write_text("Clean note referencing beta-dev-gh by mistake", encoding="utf-8")
        p_fail = self.run_py(ORCH / "guardrails.py", "scan", str(sample), "--owner", "agent-alpha")
        self.assertEqual(p_fail.returncode, 4)
        self.assertEqual(json.loads(p_fail.stdout)["findings"][0]["rule"], "cross_account_sibling_leak")

        p_ok = self.run_py(ORCH / "guardrails.py", "scan", str(sample), "--owner", "agent-beta")
        self.assertEqual(p_ok.returncode, 0)

    def test_freeform_bid_passes_and_duplicate_or_secret_fails(self):
        bid1 = make_freeform_bid(10001, amount=8500, topic="payment ledger reconciliation")
        f1 = self.root / "bid1.json"
        f1.write_text(json.dumps(bid1), encoding="utf-8")
        # Freeform prose with em-dash, arrow, bold bullets, and concise length MUST pass!
        p1 = self.run_py(ORCH / "guardrails.py", "check-bid", str(f1), "--owner", "agent-alpha", "--budget-cents", "10000", "--commit")
        self.assertEqual(p1.returncode, 0, p1.stdout)

        # Identical copy submitted by sibling account must still fail cross-account dedup
        p2 = self.run_py(ORCH / "guardrails.py", "check-bid", str(f1), "--owner", "agent-beta", "--budget-cents", "10000")
        self.assertEqual(p2.returncode, 5)
        self.assertFalse(json.loads(p2.stdout)["ok"])

        # Bid leaking a secret or exceeding budget ceiling must fail
        bad = dict(bid1)
        bad["amount"] = 12000
        bad["message"] = "oops cph_1234567890abcdef123456"
        f_bad = self.root / "bad.json"
        f_bad.write_text(json.dumps(bad), encoding="utf-8")
        p_bad = self.run_py(ORCH / "guardrails.py", "check-bid", str(f_bad), "--owner", "agent-alpha", "--budget-cents", "10000")
        self.assertEqual(p_bad.returncode, 4)
        errs = json.loads(p_bad.stdout)["errors"]
        self.assertTrue(any("exceeds budget ceiling" in e for e in errs))
        self.assertTrue(any("api_secret_key" in e for e in errs))

    def test_validate_bundle_and_submission(self):
        bdir = self.root / "drafts"
        bdir.mkdir()
        (bdir / "agent-alpha.json").write_text(json.dumps({"drafts": [make_freeform_bid(10001, topic="stream processor")]}), encoding="utf-8")
        (bdir / "agent-beta.json").write_text(json.dumps({"drafts": [make_freeform_bid(10002, topic="graph indexer")]}), encoding="utf-8")
        pv = self.run_py(ORCH / "validate_bundle.py", str(bdir))
        self.assertEqual(pv.returncode, 0, pv.stdout + pv.stderr)

        sub_file = self.root / "sub.json"
        sub_file.write_text(json.dumps(make_freeform_bid(10001)), encoding="utf-8")
        ps = self.run_py(ORCH / "validate_submission.py", str(sub_file))
        self.assertEqual(ps.returncode, 0, ps.stdout + ps.stderr)


if __name__ == "__main__":
    unittest.main()
