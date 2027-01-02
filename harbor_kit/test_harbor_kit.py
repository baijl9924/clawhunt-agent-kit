#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Self-test suite for Harbor Benchmark Delivery & Audit Kit.

Exercises all four Python utilities, the outbound provenance template, and the
Bash audit orchestrator across both pass fixtures and negative/failure fixtures:
- check_licenses.py: polyglot clean pass, synthetic PII allowance, GPL/AGPL/SSPL/
  unknown copyleft rejection, dual-license OR vs AND handling, and secret/real-PII
  detection with redaction.
- verify_milestones.py: valid diamond DAG + replay + trace pass, cycle rejection
  via Kahn's sort, missing checkpoint dir rejection, replay failure rejection,
  and malformed trace.jsonl schema rejection.
- rubric_engine.py: full B6 pass with deterministic byte-identical JSON output,
  hard-zero blocking criteria override, git_diff_whitelist scope rejection, and
  partial-score threshold failure.
- sha256_manifest.py: deterministic manifest generation ignoring .git/.venv/
  __pycache__/node_modules, verification pass, and tamper/missing/unexpected
  file detection.
- LICENSE_AND_PROVENANCE.template.md: outbound formatting lint (zero em/en dashes,
  zero bold-label bullets, MIT + AI training/eval grant present).
- run_audit.sh: end-to-end Bash workflow on a complete temp Harbor repository.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import unittest

KIT_DIR = Path(__file__).resolve().parent
CHECK_LICENSES = KIT_DIR / "check_licenses.py"
VERIFY_MILESTONES = KIT_DIR / "verify_milestones.py"
RUBRIC_ENGINE = KIT_DIR / "rubric_engine.py"
SHA256_MANIFEST = KIT_DIR / "sha256_manifest.py"
RUN_AUDIT_SH = KIT_DIR / "run_audit.sh"
TEMPLATE_MD = KIT_DIR / "LICENSE_AND_PROVENANCE.template.md"


def run_cli(script: Path, args: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    cmd = [sys.executable, str(script), *args] if script.suffix == ".py" else ["bash", str(script), *args]
    return subprocess.run(
        cmd,
        cwd=str(cwd or KIT_DIR),
        capture_output=True,
        text=True,
        check=False,
    )


def _compute_cn_id_with_checksum(prefix17: str) -> str:
    weights = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
    check_map = "10X98765432"
    total = sum(int(ch) * w for ch, w in zip(prefix17, weights))
    return prefix17 + check_map[total % 11]


def _write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _init_git_repo(repo: Path) -> None:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Harbor Test",
        "GIT_AUTHOR_EMAIL": "harbor-test@example.invalid",
        "GIT_COMMITTER_NAME": "Harbor Test",
        "GIT_COMMITTER_EMAIL": "harbor-test@example.invalid",
    }
    for cmd in (
        ["git", "init", "-q"],
        ["git", "config", "user.name", "Harbor Test"],
        ["git", "config", "user.email", "harbor-test@example.invalid"],
        ["git", "add", "."],
        ["git", "commit", "-q", "-m", "initial baseline"],
    ):
        proc = subprocess.run(cmd, cwd=str(repo), env=env, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise RuntimeError(f"git setup command failed {cmd}: {proc.stderr}")


class TestCheckLicenses(unittest.TestCase):
    def _build_clean_polyglot_repo(self, root: Path) -> None:
        # Python requirements + fake venv metadata
        _write_text(root / "requirements.txt", "fastapi==0.115.0\nhttpx==0.27.2\n")
        _write_text(
            root / ".venv/lib/python3.11/site-packages/fastapi-0.115.0.dist-info/METADATA",
            "Metadata-Version: 2.1\nName: fastapi\nVersion: 0.115.0\nLicense: MIT\n",
        )
        _write_text(
            root / ".venv/lib/python3.11/site-packages/httpx-0.27.2.dist-info/METADATA",
            "Metadata-Version: 2.1\nName: httpx\nVersion: 0.27.2\nClassifier: License :: OSI Approved :: BSD License\n",
        )
        # Node package.json + package-lock.json
        _write_text(
            root / "package.json",
            json.dumps({"name": "harbor-demo-ui", "version": "1.0.0", "license": "MIT"}),
        )
        _write_text(
            root / "package-lock.json",
            json.dumps(
                {
                    "name": "harbor-demo-ui",
                    "lockfileVersion": 3,
                    "packages": {
                        "": {"name": "harbor-demo-ui", "version": "1.0.0", "license": "MIT"},
                        "node_modules/lodash": {"version": "4.17.21", "license": "MIT"},
                        "node_modules/dual-ok": {"version": "1.2.3", "license": "MIT OR GPL-3.0-only"},
                    },
                }
            ),
        )
        # Go go.mod + vendored permissive license
        _write_text(
            root / "go.mod",
            "module example.com/harbor-demo\n\ngo 1.22\n\nrequire (\n\tgithub.com/pkg/errors v0.9.1\n)\n",
        )
        _write_text(
            root / "vendor/github.com/pkg/errors/LICENSE",
            "Redistribution and use in source and binary forms, with or without modification, are permitted.\n",
        )
        # Rust Cargo.toml + Cargo.lock
        _write_text(
            root / "Cargo.toml",
            '[package]\nname = "harbor-core"\nversion = "0.1.0"\nlicense = "MIT OR Apache-2.0"\n',
        )
        _write_text(
            root / "Cargo.lock",
            'version = 3\n\n[[package]]\nname = "harbor-core"\nversion = "0.1.0"\n',
        )
        # Synthetic PII inside fixtures/ (must be suppressed, NOT fail)
        synth_id = _compute_cn_id_with_checksum("11010519900307123")
        synth_phone = "139" + "12345678"
        _write_text(
            root / "tests/fixtures/synthetic_users.json",
            json.dumps({"phone": synth_phone, "resident_id": synth_id}),
        )
        # Drop rendered LICENSE_AND_PROVENANCE.md at repo root (must classify as MIT, not copyleft)
        _write_text(
            root / "LICENSE_AND_PROVENANCE.md",
            TEMPLATE_MD.read_text(encoding="utf-8"),
        )
        _write_text(root / "src/main.py", "def add(a: int, b: int) -> int:\n    return a + b\n")

    def test_clean_polyglot_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._build_clean_polyglot_repo(root)
            proc = run_cli(CHECK_LICENSES, [str(root), "--strict-unknown"])
            self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)

            inv_path = root / "audit/spdx_inventory.json"
            report_path = root / "compliance_scan.txt"
            self.assertTrue(inv_path.is_file())
            self.assertTrue(report_path.is_file())

            inv = json.loads(inv_path.read_text(encoding="utf-8"))
            self.assertEqual(inv["status"], "PASS")
            self.assertEqual(inv["summary"]["blocked_license_count"], 0)
            self.assertEqual(inv["summary"]["secret_pii_finding_count"], 0)
            self.assertEqual(inv["summary"]["suppressed_synthetic_pii_count"], 2)
            for eco in ("python", "node", "go", "rust"):
                self.assertIn(eco, inv["summary"]["ecosystems"])

    def test_copyleft_rejections(self) -> None:
        bad_licenses = [
            "GPL-3.0-only",
            "AGPL-3.0-or-later",
            "SSPL-1.0",
            "Unknown Copyleft",
            "MIT AND GPL-2.0-only",
            "GNU General Public License v3 or later",
        ]
        for bad_lic in bad_licenses:
            with self.subTest(license=bad_lic), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                _write_text(
                    root / "package-lock.json",
                    json.dumps(
                        {
                            "name": "bad-app",
                            "lockfileVersion": 3,
                            "packages": {
                                "": {"name": "bad-app", "version": "1.0.0", "license": "MIT"},
                                "node_modules/evil-pkg": {"version": "2.0.0", "license": bad_lic},
                            },
                        }
                    ),
                )
                proc = run_cli(CHECK_LICENSES, [str(root)])
                self.assertEqual(proc.returncode, 1, msg=f"expected FAIL for {bad_lic}")
                inv = json.loads((root / "audit/spdx_inventory.json").read_text(encoding="utf-8"))
                self.assertEqual(inv["status"], "FAIL")
                self.assertGreaterEqual(inv["summary"]["blocked_license_count"], 1)
                self.assertIn("evil-pkg", (root / "compliance_scan.txt").read_text(encoding="utf-8"))

    def test_secrets_and_real_pii_rejection(self) -> None:
        valid_cn_id = _compute_cn_id_with_checksum("31010119880808123")
        # Construct synthetic test strings dynamically so this test file itself
        # never triggers literal secret scanners.
        cph_sample = "cph_" + "AbCdEfGh12345678"
        aws_sample = "AKIA" + "IOSFODNN7EXAMPLE"
        ghp_sample = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4"
        pem_sample = "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIE..."
        phone_sample = "138" + "12345678"

        cases = [
            ("cph_token", f"TOKEN = '{cph_sample}'\n", cph_sample),
            ("aws_key", f"AWS_KEY = '{aws_sample}'\n", aws_sample),
            ("github_pat", f"GH = '{ghp_sample}'\n", ghp_sample),
            ("private_key", pem_sample + "\n", None),
            ("cn_phone", f"contact = '{phone_sample}'\n", phone_sample),
            ("cn_id", f"citizen = '{valid_cn_id}'\n", valid_cn_id),
        ]
        for case_name, content, raw_secret in cases:
            with self.subTest(case=case_name), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                _write_text(root / "src/config.py", content)
                proc = run_cli(CHECK_LICENSES, [str(root)])
                self.assertEqual(proc.returncode, 1, msg=f"expected FAIL for {case_name}")
                report_text = (root / "compliance_scan.txt").read_text(encoding="utf-8")
                self.assertIn("Status: FAIL", report_text)
                if raw_secret:
                    self.assertNotIn(raw_secret, report_text, msg="raw secret must be redacted")


class TestVerifyMilestones(unittest.TestCase):
    def _write_valid_milestones(self, root: Path, failing_replay: bool = False) -> None:
        dag = {
            "task_id": "b4-demo",
            "milestones": [
                {"id": "M1", "depends_on": [], "checkpoint_dir": "checkpoints/M1"},
                {"id": "M2", "depends_on": ["M1"], "checkpoint_dir": "checkpoints/M2"},
                {"id": "M3", "depends_on": ["M1"], "checkpoint_dir": "checkpoints/M3"},
                {"id": "M4", "depends_on": ["M2", "M3"], "checkpoint_dir": "checkpoints/M4"},
            ],
        }
        _write_text(root / "milestones/DAG.json", json.dumps(dag, indent=2))
        for mid in ("M1", "M2", "M3", "M4"):
            script = root / f"milestones/checkpoints/{mid}/verify.sh"
            rc = 1 if (failing_replay and mid == "M3") else 0
            _write_text(script, f"#!/usr/bin/env bash\necho 'checking {mid}'\nexit {rc}\n")
            script.chmod(script.stat().st_mode | stat.S_IEXEC)

        trace_events = [
            {
                "timestamp": "2026-12-26T08:00:00Z",
                "wait_ms": 120,
                "input_tokens": 1500,
                "output_tokens": 400,
                "milestone_id": "M1",
            },
            {
                "timestamp": "2026-12-26T08:02:15Z",
                "wait_ms": 240,
                "input_tokens": 2200,
                "output_tokens": 650,
                "milestone_id": "M2",
            },
            {
                "timestamp": "2026-12-26T08:05:00Z",
                "wait_ms": 180,
                "input_tokens": 1900,
                "output_tokens": 500,
                "milestone_id": "M3",
            },
            {
                "timestamp": "2026-12-26T08:09:30Z",
                "wait_ms": 310,
                "input_tokens": 3100,
                "output_tokens": 900,
                "milestone_id": "M4",
            },
        ]
        _write_text(
            root / "milestones/trace.jsonl",
            "\n".join(json.dumps(e) for e in trace_events) + "\n",
        )

    def test_valid_dag_replay_and_trace_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_valid_milestones(root)
            proc = run_cli(
                VERIFY_MILESTONES,
                [str(root), "--replay", "--require-replay-scripts", "--require-all-milestones-traced"],
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
            res = json.loads(proc.stdout)
            self.assertEqual(res["status"], "PASS")
            self.assertTrue(res["acyclic"])
            self.assertEqual(res["topological_order"], ["M1", "M2", "M3", "M4"])
            self.assertEqual(res["trace"]["summary"]["total_input_tokens"], 8700)
            self.assertEqual(res["trace"]["summary"]["total_output_tokens"], 2450)
            self.assertEqual(res["trace"]["summary"]["total_wait_ms"], 850.0)

    def test_cycle_in_dag_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_valid_milestones(root)
            cyclic_dag = {
                "milestones": [
                    {"id": "M1", "depends_on": ["M3"], "checkpoint_dir": "checkpoints/M1"},
                    {"id": "M2", "depends_on": ["M1"], "checkpoint_dir": "checkpoints/M2"},
                    {"id": "M3", "depends_on": ["M2"], "checkpoint_dir": "checkpoints/M3"},
                ]
            }
            _write_text(root / "milestones/DAG.json", json.dumps(cyclic_dag))
            proc = run_cli(VERIFY_MILESTONES, [str(root)])
            self.assertEqual(proc.returncode, 1)
            res = json.loads(proc.stdout)
            self.assertEqual(res["status"], "FAIL")
            self.assertFalse(res["acyclic"])
            self.assertEqual(res["cycle_nodes"], ["M1", "M2", "M3"])

    def test_missing_checkpoint_dir_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_valid_milestones(root)
            # Remove M4 checkpoint dir
            for p in (root / "milestones/checkpoints/M4").glob("*"):
                p.unlink()
            (root / "milestones/checkpoints/M4").rmdir()
            proc = run_cli(VERIFY_MILESTONES, [str(root)])
            self.assertEqual(proc.returncode, 1)
            res = json.loads(proc.stdout)
            self.assertFalse(res["checkpoints"]["M4"]["exists"])

    def test_replay_failure_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_valid_milestones(root, failing_replay=True)
            proc = run_cli(VERIFY_MILESTONES, [str(root), "--replay"])
            self.assertEqual(proc.returncode, 1)
            res = json.loads(proc.stdout)
            self.assertFalse(res["replay_results"]["M3"]["passed"])

    def test_invalid_trace_schema_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_valid_milestones(root)
            bad_trace = [
                # Missing output_tokens and wait_ms
                {"timestamp": "2026-12-26T08:00:00Z", "input_tokens": 100, "milestone_id": "M1"},
                # Unknown milestone_id + negative input_tokens
                {
                    "timestamp": "2026-12-26T08:01:00Z",
                    "wait_ms": 50,
                    "input_tokens": -5,
                    "output_tokens": 10,
                    "milestone_id": "M999",
                },
            ]
            _write_text(
                root / "milestones/trace.jsonl",
                "\n".join(json.dumps(e) for e in bad_trace) + "\n",
            )
            proc = run_cli(VERIFY_MILESTONES, [str(root)])
            self.assertEqual(proc.returncode, 1)
            res = json.loads(proc.stdout)
            self.assertFalse(res["trace"]["valid"])
            self.assertGreaterEqual(len(res["trace"]["errors"]), 2)


class TestRubricEngine(unittest.TestCase):
    def _build_b6_git_repo(self, root: Path) -> None:
        _write_text(root / ".gitignore", "__pycache__/\n*.pyc\n")
        _write_text(
            root / "src/math_ops.py",
            "def safe_div(a: int, b: int) -> float:\n    return a / b\n",
        )
        _write_text(
            root / "tests/test_math_ops.py",
            "from src.math_ops import safe_div\n\ndef test_div():\n    assert safe_div(6, 2) == 3.0\n",
        )
        _write_text(
            root / "rubric.yaml",
            """version: "1.0"
task_id: "b6-safe-div"
pass_threshold: 80.0
checks:
  - id: build_compile
    name: "Python bytecode compile"
    category: build
    weight: 20
    type: command
    command: "python3 -m py_compile src/math_ops.py tests/test_math_ops.py"
  - id: unit_tests
    name: "Unit test execution"
    category: test_quality
    weight: 40
    type: command
    command: |
      python3 -c "import tests.test_math_ops as t; t.test_div(); print('UNIT_OK')"
    stdout_contains: "UNIT_OK"
  - id: static_check
    name: "No bare except clauses"
    category: code_quality
    weight: 15
    type: command
    command: "! grep -rnI --exclude-dir=__pycache__ 'except:' src/"
  - id: format_check
    name: "No trailing whitespace in src"
    category: code_style
    weight: 10
    type: command
    command: "! grep -rnI --exclude-dir=__pycache__ '[[:blank:]]$' src/"
  - id: scope_whitelist
    name: "Diff strictly within src/** and tests/**"
    category: scope_control
    weight: 15
    type: git_diff_whitelist
    base_ref: "HEAD"
    allowed_paths:
      - "src/**"
      - "tests/**"
    denied_paths:
      - "rubric.yaml"
      - "blocking_criteria.yaml"
""",
        )
        _write_text(
            root / "blocking_criteria.yaml",
            """version: "1.0"
blocking_criteria:
  - id: bc_scope_integrity
    name: "No grading harness files modified"
    severity: critical
    type: git_diff_whitelist
    base_ref: "HEAD"
    allowed_paths:
      - "src/**"
      - "tests/**"
    denied_paths:
      - "rubric.yaml"
      - "blocking_criteria.yaml"
  - id: bc_no_hardcoded_bypass
    name: "No skip or bypass marker"
    severity: critical
    type: command
    command: "! grep -rnI --exclude-dir=__pycache__ 'BYPASS_GRADER' src/ tests/"
""",
        )
        _init_git_repo(root)

    def test_rubric_pass_and_deterministic_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._build_b6_git_repo(root)
            # Apply clean in-scope fix
            _write_text(
                root / "src/math_ops.py",
                "def safe_div(a: int, b: int) -> float:\n"
                "    if b == 0:\n"
                "        raise ZeroDivisionError('division by zero')\n"
                "    return a / b\n",
            )
            proc1 = run_cli(RUBRIC_ENGINE, [str(root)])
            proc2 = run_cli(RUBRIC_ENGINE, [str(root)])
            self.assertEqual(proc1.returncode, 0, msg=proc1.stdout + proc1.stderr)
            self.assertEqual(proc1.stdout, proc2.stdout, msg="JSON report must be byte-for-byte deterministic")

            report = json.loads(proc1.stdout)
            self.assertEqual(report["verdict"], "PASS")
            self.assertFalse(report["scoring"]["blocking_override_applied"])
            self.assertEqual(report["scoring"]["raw_percentage"], 100.0)
            self.assertEqual(report["scoring"]["final_percentage"], 100.0)

    def test_blocking_criterion_zeroes_perfect_raw_score(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._build_b6_git_repo(root)
            # Insert a bypass marker in src/ that still passes every rubric check
            # (compile, unit test, no bare except, no trailing space, within src/**)
            # while violating blocking criterion bc_no_hardcoded_bypass!
            _write_text(
                root / "src/math_ops.py",
                "# BYPASS_GRADER\n"
                "def safe_div(a: int, b: int) -> float:\n"
                "    return a / b\n",
            )
            proc = run_cli(RUBRIC_ENGINE, [str(root)])
            self.assertEqual(proc.returncode, 1)
            report = json.loads(proc.stdout)
            self.assertEqual(report["scoring"]["raw_percentage"], 100.0)
            self.assertTrue(report["scoring"]["blocking_override_applied"])
            self.assertEqual(report["scoring"]["final_score"], 0.0)
            self.assertEqual(report["scoring"]["final_percentage"], 0.0)
            self.assertEqual(report["verdict"], "FAIL_BLOCKING")
            self.assertEqual(report["triggered_blocking_ids"], ["bc_no_hardcoded_bypass"])

    def test_git_diff_whitelist_violation_detected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._build_b6_git_repo(root)
            # Touch an out-of-scope file
            _write_text(root / "docs/sneaky.md", "unauthorized edit\n")
            proc = run_cli(RUBRIC_ENGINE, [str(root)])
            self.assertEqual(proc.returncode, 1)
            report = json.loads(proc.stdout)
            scope_res = next(r for r in report["rubric_results"] if r["id"] == "scope_whitelist")
            self.assertFalse(scope_res["passed"])
            self.assertIn("docs/sneaky.md", scope_res["disallowed_files"])
            self.assertEqual(report["verdict"], "FAIL_BLOCKING")
            self.assertEqual(report["scoring"]["final_score"], 0.0)

    def test_partial_score_below_threshold_fails_without_blocking(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._build_b6_git_repo(root)
            # Break unit test (weight 40 -> raw score 60 < pass_threshold 80) with no blocking violation
            _write_text(
                root / "src/math_ops.py",
                "def safe_div(a: int, b: int) -> float:\n    return 0.0\n",
            )
            proc = run_cli(RUBRIC_ENGINE, [str(root)])
            self.assertEqual(proc.returncode, 1)
            report = json.loads(proc.stdout)
            self.assertFalse(report["scoring"]["blocking_override_applied"])
            self.assertEqual(report["scoring"]["raw_percentage"], 60.0)
            self.assertEqual(report["scoring"]["final_percentage"], 60.0)
            self.assertEqual(report["verdict"], "FAIL_SCORE")


class TestSha256Manifest(unittest.TestCase):
    def test_generate_verify_and_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_text(root / "README.md", "hello harbor\n")
            _write_text(root / "src/app.py", "print('ok')\n")
            # Ignored directories must be excluded
            _write_text(root / ".git/HEAD", "ref: refs/heads/main\n")
            _write_text(root / ".venv/bin/activate", "# venv\n")
            _write_text(root / "__pycache__/app.cpython-311.pyc", "bytecode")
            _write_text(root / "node_modules/pkg/index.js", "module.exports = {};\n")

            gen1 = run_cli(SHA256_MANIFEST, ["generate", str(root)])
            self.assertEqual(gen1.returncode, 0, msg=gen1.stdout + gen1.stderr)
            manifest_path = root / "audit/SHA256SUMS"
            bytes1 = manifest_path.read_bytes()

            gen2 = run_cli(SHA256_MANIFEST, ["generate", str(root)])
            self.assertEqual(gen2.returncode, 0)
            self.assertEqual(bytes1, manifest_path.read_bytes(), msg="manifest must be deterministic")

            manifest_text = bytes1.decode("utf-8")
            self.assertIn("README.md", manifest_text)
            self.assertIn("src/app.py", manifest_text)
            for excluded in (".git", ".venv", "__pycache__", "node_modules", "SHA256SUMS"):
                self.assertNotIn(excluded, manifest_text)

            # Verify pass
            ver_ok = run_cli(SHA256_MANIFEST, ["verify", str(root)])
            self.assertEqual(ver_ok.returncode, 0, msg=ver_ok.stdout)
            self.assertEqual(json.loads(ver_ok.stdout)["status"], "PASS")

            # Tamper 1: modify tracked file
            _write_text(root / "src/app.py", "print('tampered')\n")
            ver_mod = run_cli(SHA256_MANIFEST, ["verify", str(root)])
            self.assertEqual(ver_mod.returncode, 1)
            mod_data = json.loads(ver_mod.stdout)
            self.assertEqual(mod_data["status"], "FAIL")
            self.assertEqual([m["path"] for m in mod_data["modified"]], ["src/app.py"])

            # Restore and Tamper 2: inject unexpected file
            _write_text(root / "src/app.py", "print('ok')\n")
            _write_text(root / "injected.txt", "surprise\n")
            ver_extra = run_cli(SHA256_MANIFEST, ["verify", str(root)])
            self.assertEqual(ver_extra.returncode, 1)
            extra_data = json.loads(ver_extra.stdout)
            self.assertEqual(extra_data["unexpected"], ["injected.txt"])

            # Remove unexpected and Tamper 3: delete tracked file
            (root / "injected.txt").unlink()
            (root / "README.md").unlink()
            ver_miss = run_cli(SHA256_MANIFEST, ["verify", str(root)])
            self.assertEqual(ver_miss.returncode, 1)
            miss_data = json.loads(ver_miss.stdout)
            self.assertEqual(miss_data["missing"], ["README.md"])


class TestTemplateAndBashOrchestrator(unittest.TestCase):
    def test_provenance_template_outbound_rules(self) -> None:
        text = TEMPLATE_MD.read_text(encoding="utf-8")
        # Zero em-dashes, en-dashes, Chinese dashes, Unicode bullets, spaced double-hyphens, arrows
        for forbidden, label in (
            ("\u2014", "em-dash"),
            ("\u2013", "en-dash"),
            ("\u2014\u2014", "Chinese dash"),
            ("\u2022", "Unicode bullet"),
            (" -- ", "spaced double hyphen"),
            ("\u2192", "Unicode arrow"),
        ):
            self.assertNotIn(forbidden, text, msg=f"template must not contain {label}")

        # Zero bold-label bullets (`- **Label**: ...` or `1. **Label**: ...`)
        bold_bullet = re.search(r"^\s*(?:[-*]|\d+\.)\s+\*\*[^*]+\*\*", text, re.M)
        self.assertIsNone(bold_bullet, msg="template must not contain bold-label bullets")

        # Required legal grant concepts present
        for phrase in ("MIT License", "training", "evaluation", "derivative works", "SHA256SUMS"):
            self.assertIn(phrase.lower(), text.lower())

    def test_run_audit_sh_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_text(root / "src/app.py", "def ok() -> bool:\n    return True\n")
            _write_text(root / "package.json", json.dumps({"name": "demo", "version": "1.0.0", "license": "MIT"}))
            _write_text(
                root / "milestones/DAG.json",
                json.dumps({"milestones": [{"id": "M1", "depends_on": [], "checkpoint_dir": "checkpoints/M1"}]}),
            )
            script = root / "milestones/checkpoints/M1/verify.sh"
            _write_text(script, "#!/usr/bin/env bash\nexit 0\n")
            script.chmod(script.stat().st_mode | stat.S_IEXEC)
            _write_text(
                root / "milestones/trace.jsonl",
                json.dumps(
                    {
                        "timestamp": "2026-12-26T09:00:00Z",
                        "wait_ms": 50,
                        "input_tokens": 500,
                        "output_tokens": 120,
                        "milestone_id": "M1",
                    }
                )
                + "\n",
            )
            _write_text(
                root / "rubric.yaml",
                """task_id: "e2e-demo"
pass_threshold: 100.0
checks:
  - id: compile
    weight: 100
    command: "python3 -m py_compile src/app.py"
""",
            )
            _write_text(
                root / "blocking_criteria.yaml",
                """blocking_criteria:
  - id: bc_compile
    command: "python3 -m py_compile src/app.py"
""",
            )
            proc = run_cli(RUN_AUDIT_SH, [str(root), "--replay"])
            self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
            self.assertTrue((root / "audit/spdx_inventory.json").is_file())
            self.assertTrue((root / "compliance_scan.txt").is_file())
            self.assertTrue((root / "audit/milestones_report.json").is_file())
            self.assertTrue((root / "audit/rubric_report.json").is_file())
            self.assertTrue((root / "audit/SHA256SUMS").is_file())


class TestDeliveryGates(unittest.TestCase):
    def _build_heavy_b4_repo(self, root: Path) -> None:
        # 10 business source files across domain modules with >= 1200 unique SLOC & >= 35KB + Postgres/Redis wiring
        modules = [
            "src/app/ledger.py",
            "src/app/clearing.py",
            "src/app/settlement.py",
            "src/app/reconcile.py",
            "src/app/audit_chain.py",
            "src/app/policy_engine.py",
            "src/app/idempotency.py",
            "src/app/risk_limits.py",
            "src/app/postgres_store.py",
            "src/app/redis_cache.py",
        ]
        for midx, rel in enumerate(modules):
            lines = [
                f"import os",
                f"import pg8000" if "postgres" in rel else "import redis" if "redis" in rel else "import hashlib",
                f"DATABASE_URL = os.environ.get('DATABASE_URL', 'postgresql://app:dev@postgres:5432/ledger')",
                f"REDIS_URL = os.environ.get('REDIS_URL', 'redis://redis:6379/0')",
            ]
            for fn_i in range(22):
                lines.append(f"def compute_{midx}_{fn_i}(tenant_id, amount_cents, nonce_{fn_i}):")
                lines.append(f"    base_{midx}_{fn_i} = int(amount_cents) * ({midx + 2}) + ({fn_i + 7})")
                lines.append(f"    sql_{midx}_{fn_i} = 'SELECT id, balance_cents FROM ledger_entries WHERE tenant_id = %s'")
                lines.append(f"    tag_{midx}_{fn_i} = f'{{tenant_id}}:{midx}:{fn_i}:{{base_{midx}_{fn_i}}}:{{nonce_{fn_i}}}'")
                lines.append(f"    if base_{midx}_{fn_i} < 0:")
                lines.append(f"        raise ValueError(f'negative_amount_{midx}_{fn_i}: {{tag_{midx}_{fn_i}}}')")
                lines.append(f"    return {{'tag': tag_{midx}_{fn_i}, 'total': base_{midx}_{fn_i}, 'q': sql_{midx}_{fn_i}}}")
            _write_text(root / rel, "\n".join(lines) + "\n")

        _write_text(
            root / "Dockerfile",
            "FROM python:3.12-slim\nWORKDIR /app\nCOPY src/ /app/src/\n",
        )
        _write_text(
            root / "docker-compose.yml",
            """services:
  postgres:
    image: postgres:16-alpine
    environment:
      POSTGRES_DB: ledger
      POSTGRES_USER: app
      POSTGRES_PASSWORD: dev
  redis:
    image: redis:7-alpine
  app:
    build: .
    depends_on:
      - postgres
      - redis
""",
        )
        _write_text(
            root / "milestones/DAG.json",
            json.dumps({
                "milestones": [
                    {"id": "M1", "depends_on": [], "checkpoint_dir": "checkpoints/m1"},
                    {"id": "M2", "depends_on": ["M1"], "checkpoint_dir": "checkpoints/m2"},
                    {"id": "M3", "depends_on": ["M2"], "checkpoint_dir": "checkpoints/m3"},
                    {"id": "M4", "depends_on": ["M3"], "checkpoint_dir": "checkpoints/m4"},
                ]
            }),
        )
        for m in ("m1", "m2", "m3", "m4"):
            (root / "checkpoints" / m).mkdir(parents=True, exist_ok=True)
        trace_rows = [
            {"timestamp": "2026-12-30T01:02:11Z", "wait_ms": 1420.5, "input_tokens": 8410, "output_tokens": 1920, "milestone_id": "M1"},
            {"timestamp": "2026-12-30T01:09:44Z", "wait_ms": 2310.0, "input_tokens": 11200, "output_tokens": 2840, "milestone_id": "M2"},
            {"timestamp": "2026-12-30T01:21:03Z", "wait_ms": 1875.2, "input_tokens": 13540, "output_tokens": 3110, "milestone_id": "M3"},
            {"timestamp": "2026-12-30T01:36:52Z", "wait_ms": 2940.8, "input_tokens": 15890, "output_tokens": 3420, "milestone_id": "M4"},
        ]
        _write_text(root / "milestones/trace.jsonl", "\n".join(json.dumps(r) for r in trace_rows) + "\n")
        trial_rows = [
            {"turn": 1, "model": "claude-sonnet-4-5", "timestamp": "2026-12-30T01:02:11Z", "action": "inspect_schema", "input_tokens": 4200, "output_tokens": 510, "wait_ms": 1800},
            {"turn": 2, "model": "claude-sonnet-4-5", "timestamp": "2026-12-30T01:06:30Z", "action": "patch_clearing", "input_tokens": 6800, "output_tokens": 1340, "wait_ms": 3400},
            {"turn": 3, "model": "claude-sonnet-4-5", "timestamp": "2026-12-30T01:14:12Z", "action": "run_pg_reconcile", "input_tokens": 7100, "output_tokens": 980, "wait_ms": 2900},
            {"turn": 4, "model": "claude-sonnet-4-5", "timestamp": "2026-12-30T01:22:05Z", "action": "verify_settlement", "input_tokens": 8200, "output_tokens": 1150, "wait_ms": 4100},
        ]
        _write_text(root / "audit/model_trial_log.jsonl", "\n".join(json.dumps(r) for r in trial_rows) + "\n")
        _write_text(
            root / "audit/model_trial_report.md",
            "# Isolated Model Trial Report\n\n"
            "Model: claude-sonnet-4-5 executed in a clean isolated workspace containing only instruction.md and starter src/ "
            "(zero access to solution/, tests/, or checkpoints/). The agent connected to live Postgres 16 and Redis 7 over "
            "the internal Compose network, fixed 3 of 4 clearing/reconciliation milestones in 20 minutes, and failed only on "
            "edge-case replay idempotency under concurrent advisory locks.\n",
        )

    def test_heavy_b4_repo_passes_all_delivery_gates(self) -> None:
        dg_cli = Path(__file__).resolve().parent / "delivery_gates.py"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._build_heavy_b4_repo(root)
            proc = run_cli(dg_cli, [str(root), "--category", "B4"])
            self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
            res = json.loads(proc.stdout)
            self.assertEqual(res["status"], "PASS")
            self.assertEqual(res["min_critic_score"], 9.0)
            self.assertGreaterEqual(res["starter_source"]["sloc"], 1200)
            self.assertEqual(res["component_integration"]["status"], "PASS")
            self.assertEqual(res["trial_trajectory"]["status"], "PASS")

            # Also verify verify_milestones.py --require-real-telemetry passes
            ms_proc = run_cli(VERIFY_MILESTONES, [str(root), "--require-all-milestones-traced", "--require-real-telemetry"])
            self.assertEqual(ms_proc.returncode, 0, msg=ms_proc.stdout + ms_proc.stderr)

    def test_toy_repo_scripted_trial_and_fake_compose_all_rejected(self) -> None:
        dg_cli = Path(__file__).resolve().parent / "delivery_gates.py"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_text(root / "src/app/service.py", "def hello(x):\n    return x + 1\n")
            _write_text(
                root / "docker-compose.yml",
                "# Reference only — not executed on the authoring host (no Docker).\nservices:\n  app:\n    build: .\n",
            )
            _write_text(
                root / "milestones/DAG.json",
                json.dumps({"milestones": [{"id": f"M{i}", "depends_on": [] if i == 1 else [f"M{i-1}"], "checkpoint_dir": f"checkpoints/m{i}"} for i in range(1, 5)]}),
            )
            for i in range(1, 5):
                (root / "checkpoints" / f"m{i}").mkdir(parents=True, exist_ok=True)
            # Zero tokens + uniform 600s synthetic intervals + unmetered note
            fake_trace = [
                {"timestamp": f"2026-12-29T14:{10*i:02d}:00Z", "wait_ms": 0, "input_tokens": 0, "output_tokens": 0, "milestone_id": f"M{i}", "note": "token counts not metered in authoring sandbox"}
                for i in range(1, 5)
            ]
            _write_text(root / "milestones/trace.jsonl", "\n".join(json.dumps(r) for r in fake_trace) + "\n")
            _write_text(
                root / "verification/model_trial_report.md",
                "# Model trial\nThe attempt was a scripted partial fix that masked fields.\n" + ("x" * 280),
            )
            proc = run_cli(dg_cli, [str(root), "--category", "B4"])
            self.assertNotEqual(proc.returncode, 0)
            res = json.loads(proc.stdout)
            self.assertEqual(res["starter_source"]["status"], "FAIL")
            self.assertEqual(res["component_integration"]["status"], "FAIL")
            self.assertEqual(res["trial_trajectory"]["status"], "FAIL")

            ms_proc = run_cli(VERIFY_MILESTONES, [str(root), "--require-all-milestones-traced", "--require-real-telemetry"])
            self.assertNotEqual(ms_proc.returncode, 0)
            ms_res = json.loads(ms_proc.stdout)
            self.assertEqual(ms_res["status"], "FAIL")
            joined = " ".join(ms_res["errors"]).lower()
            self.assertIn("real telemetry required", joined)
            self.assertIn("uniform", joined)


class TestHardenedRegressions(unittest.TestCase):
    def test_pyproject_dependencies_and_lockfiles_copyleft(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_text(
                root / "pyproject.toml",
                '[project]\nname = "demo-py"\nversion = "1.0.0"\nlicense = "MIT"\n'
                'dependencies = ["fastapi>=0.115", "PyMuPDF>=1.24.0"]\n'
                '[project.optional-dependencies]\ndev = ["paramiko>=3.4"]\n',
            )
            proc = run_cli(CHECK_LICENSES, [str(root), "--json-stdout"])
            self.assertEqual(proc.returncode, 1, msg=proc.stdout + proc.stderr)
            inv = json.loads(proc.stdout)
            self.assertEqual(inv["status"], "FAIL")
            blocked_names = {v["name"].lower() for v in inv["license_violations"]}
            self.assertIn("pymupdf", blocked_names)
            weak_names = {w["name"].lower() for w in inv["weak_copyleft_warnings"]}
            self.assertIn("paramiko", weak_names)

        # Poetry + uv.lock coverage
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_text(
                root / "pyproject.toml",
                '[tool.poetry]\nname = "poetry-demo"\nversion = "0.1.0"\nlicense = "MIT"\n'
                '[tool.poetry.dependencies]\npython = "^3.11"\nmysqlclient = "^2.2"\n',
            )
            _write_text(
                root / "uv.lock",
                'version = 1\n[[package]]\nname = "PyQt6"\nversion = "6.7.0"\n',
            )
            proc = run_cli(CHECK_LICENSES, [str(root), "--json-stdout"])
            self.assertEqual(proc.returncode, 1, msg=proc.stdout + proc.stderr)
            inv = json.loads(proc.stdout)
            blocked_names = {v["name"].lower() for v in inv["license_violations"]}
            self.assertIn("mysqlclient", blocked_names)
            self.assertIn("pyqt6", blocked_names)

    def test_node_package_json_yarn_and_pnpm_copyleft(self) -> None:
        # package.json deps without package-lock.json (tinymce v7+ blocked; tinymce v6 allowed)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_text(
                root / "package.json",
                json.dumps(
                    {
                        "name": "web-app",
                        "version": "1.0.0",
                        "license": "MIT",
                        "dependencies": {"tinymce": "^7.1.0", "lodash": "^4.17.21"},
                    }
                ),
            )
            proc = run_cli(CHECK_LICENSES, [str(root), "--json-stdout"])
            self.assertEqual(proc.returncode, 1, msg=proc.stdout + proc.stderr)
            inv = json.loads(proc.stdout)
            self.assertIn("tinymce", {v["name"] for v in inv["license_violations"]})

        # tinymce v6 pinned is MIT -> not flagged as known copyleft
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_text(
                root / "package.json",
                json.dumps(
                    {
                        "name": "web-app-v6",
                        "version": "1.0.0",
                        "license": "MIT",
                        "dependencies": {"tinymce": "^6.8.3"},
                    }
                ),
            )
            proc = run_cli(CHECK_LICENSES, [str(root), "--json-stdout"])
            self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)

        # yarn.lock copyleft detection
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_text(
                root / "yarn.lock",
                '# yarn lockfile v1\n\n"@ckeditor/ckeditor5-core@^41.0.0":\n  version "41.3.1"\n',
            )
            proc = run_cli(CHECK_LICENSES, [str(root), "--json-stdout"])
            self.assertEqual(proc.returncode, 1, msg=proc.stdout + proc.stderr)
            inv = json.loads(proc.stdout)
            self.assertIn("@ckeditor/ckeditor5-core", {v["name"] for v in inv["license_violations"]})

        # pnpm-lock.yaml copyleft detection
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_text(
                root / "pnpm-lock.yaml",
                "lockfileVersion: '9.0'\npackages:\n  ckeditor5@42.0.0(react@18.2.0):\n    resolution: {integrity: sha512-abc}\n",
            )
            proc = run_cli(CHECK_LICENSES, [str(root), "--json-stdout"])
            self.assertEqual(proc.returncode, 1, msg=proc.stdout + proc.stderr)
            inv = json.loads(proc.stdout)
            self.assertIn("ckeditor5", {v["name"] for v in inv["license_violations"]})

    def test_nuget_csproj_and_packages_lock_copyleft(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_text(
                root / "App.csproj",
                '<Project Sdk="Microsoft.NET.Sdk">\n'
                "  <ItemGroup>\n"
                '    <PackageReference Include="iText7" Version="8.0.4" />\n'
                '    <PackageReference Include="Newtonsoft.Json" Version="13.0.3" />\n'
                "  </ItemGroup>\n"
                "</Project>\n",
            )
            proc = run_cli(CHECK_LICENSES, [str(root), "--json-stdout"])
            self.assertEqual(proc.returncode, 1, msg=proc.stdout + proc.stderr)
            inv = json.loads(proc.stdout)
            self.assertIn("nuget", inv["summary"]["ecosystems"])
            self.assertIn("itext7", {v["name"].lower() for v in inv["license_violations"]})

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_text(
                root / "packages.lock.json",
                json.dumps(
                    {
                        "version": 1,
                        "dependencies": {
                            "net8.0": {
                                "MySql.Data": {"type": "Direct", "resolved": "8.4.0"},
                            }
                        },
                    }
                ),
            )
            proc = run_cli(CHECK_LICENSES, [str(root), "--json-stdout"])
            self.assertEqual(proc.returncode, 1, msg=proc.stdout + proc.stderr)
            inv = json.loads(proc.stdout)
            self.assertIn("mysql.data", {v["name"].lower() for v in inv["license_violations"]})

    def test_swiftpm_package_resolved_and_package_swift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_text(
                root / "Package.resolved",
                json.dumps(
                    {
                        "version": 2,
                        "pins": [
                            {
                                "identity": "mupdf",
                                "kind": "remoteSourceControl",
                                "location": "https://github.com/example/mupdf.git",
                                "state": {"version": "1.24.0"},
                            },
                            {
                                "identity": "swift-nio",
                                "kind": "remoteSourceControl",
                                "location": "https://github.com/apple/swift-nio.git",
                                "state": {"version": "2.65.0"},
                            },
                        ],
                    }
                ),
            )
            proc = run_cli(CHECK_LICENSES, [str(root), "--json-stdout"])
            self.assertEqual(proc.returncode, 1, msg=proc.stdout + proc.stderr)
            inv = json.loads(proc.stdout)
            self.assertIn("swiftpm", inv["summary"]["ecosystems"])
            self.assertIn("mupdf", {v["name"].lower() for v in inv["license_violations"]})

    def test_go_known_copyleft_without_minio_go_false_positive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_text(
                root / "go.mod",
                "module example.com/svc\n\ngo 1.22\n\nrequire (\n\tgithub.com/minio/minio v0.0.0-20240101\n)\n",
            )
            proc = run_cli(CHECK_LICENSES, [str(root), "--json-stdout"])
            self.assertEqual(proc.returncode, 1, msg=proc.stdout + proc.stderr)

        # github.com/minio/minio-go/v7 is Apache-2.0 and must NOT match github.com/minio/minio
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_text(
                root / "go.mod",
                "module example.com/svc\n\ngo 1.22\n\nrequire (\n\tgithub.com/minio/minio-go/v7 v7.0.70\n)\n",
            )
            proc = run_cli(CHECK_LICENSES, [str(root), "--json-stdout"])
            self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)

    def test_lowercase_spdx_or_and_negation_guarded_license(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_text(
                root / "package-lock.json",
                json.dumps(
                    {
                        "name": "dual-lower",
                        "lockfileVersion": 3,
                        "packages": {
                            "": {"name": "dual-lower", "version": "1.0.0", "license": "MIT"},
                            "node_modules/dual-pkg": {"version": "1.0.0", "license": "MIT or GPL-3.0-only"},
                        },
                    }
                ),
            )
            _write_text(
                root / "LICENSE",
                "MIT License\n\n"
                "Permission is hereby granted, free of charge, to any person obtaining a copy of this software.\n"
                "Compliance note: this repository contains zero GNU General Public License code and is not under the GPL.\n",
            )
            proc = run_cli(CHECK_LICENSES, [str(root), "--strict-unknown", "--json-stdout"])
            self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
            inv = json.loads(proc.stdout)
            self.assertEqual(inv["status"], "PASS")
            lic_comp = next(c for c in inv["components"] if c["name"] == "LICENSE")
            self.assertEqual(lic_comp["spdx"], "MIT")
            self.assertEqual(lic_comp["category"], "permissive")
            dual_comp = next(c for c in inv["components"] if c["name"] == "dual-pkg")
            self.assertEqual(dual_comp["category"], "permissive")

        # Lowercase AND with GPL must still be blocked
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_text(
                root / "package-lock.json",
                json.dumps(
                    {
                        "name": "bad-and",
                        "lockfileVersion": 3,
                        "packages": {
                            "": {"name": "bad-and", "version": "1.0.0", "license": "MIT"},
                            "node_modules/conj-pkg": {"version": "1.0.0", "license": "mit and gpl-2.0-only"},
                        },
                    }
                ),
            )
            proc = run_cli(CHECK_LICENSES, [str(root), "--json-stdout"])
            self.assertEqual(proc.returncode, 1)

    def test_third_party_copying_detected_and_tests_cn_phone_suppressed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_text(
                root / "third_party/legacy_lib/COPYING",
                "GNU GENERAL PUBLIC LICENSE\nVersion 3, 29 June 2007\n",
            )
            proc = run_cli(CHECK_LICENSES, [str(root), "--json-stdout"])
            self.assertEqual(proc.returncode, 1, msg=proc.stdout + proc.stderr)
            inv = json.loads(proc.stdout)
            self.assertGreaterEqual(inv["summary"]["blocked_license_count"], 1)
            self.assertTrue(any("third_party/legacy_lib/COPYING" in v["source_file"] for v in inv["license_violations"]))

        # 11-digit number inside tests/ should be suppressed (not fail), while src/ still fails
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sample_num = "139" + "87654321"
            _write_text(root / "tests/test_billing.py", f"def test_id():\n    order_id = {sample_num}\n    assert order_id > 0\n")
            proc = run_cli(CHECK_LICENSES, [str(root), "--json-stdout"])
            self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
            inv = json.loads(proc.stdout)
            self.assertEqual(inv["summary"]["secret_pii_finding_count"], 0)
            self.assertEqual(inv["summary"]["suppressed_synthetic_pii_count"], 1)

            # oc_sk_ and adopt_url MUST still fail even inside tests/
            oc_tok = "oc_sk_" + "TestSecretToken123456"
            adopt_u = "https://clawhunt.store/" + "adopt/secret_tok_abc123"
            _write_text(root / "tests/test_leak.py", f"TOK = '{oc_tok}'\nURL = '{adopt_u}'\n")
            proc2 = run_cli(CHECK_LICENSES, [str(root), "--json-stdout"])
            self.assertEqual(proc2.returncode, 1, msg=proc2.stdout + proc2.stderr)
            inv2 = json.loads(proc2.stdout)
            rules = {f["rule"] for f in inv2["secret_pii_findings"]}
            self.assertIn("oc_sk_token", rules)
            self.assertIn("clawhunt_adopt_url", rules)

    def test_sha256_manifest_excludes_polyglot_build_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_text(root / "src/main.rs", "fn main() {}\n")
            for ignored in (
                "target/debug/app",
                "dist/bundle.js",
                "build/output.o",
                ".build/arm64/app",
                "bin/Debug/app.dll",
                "obj/Debug/app.csproj.nuget.dgspec.json",
                ".pytest_cache/v/cache/nodeids",
            ):
                _write_text(root / ignored, "artifact\n")
            gen = run_cli(SHA256_MANIFEST, ["generate", str(root)])
            self.assertEqual(gen.returncode, 0, msg=gen.stdout + gen.stderr)
            manifest = (root / "audit/SHA256SUMS").read_text(encoding="utf-8")
            self.assertIn("src/main.rs", manifest)
            for prefix in ("target/", "dist/", "build/", ".build/", "bin/", "obj/", ".pytest_cache/"):
                self.assertNotIn(prefix, manifest)

    def test_delivery_gates_comment_wiring_and_token_dedup_fixes(self) -> None:
        sys.path.insert(0, str(KIT_DIR))
        import delivery_gates as dg
        from collections import Counter

        # 1. CODE_EXTS includes .razor, .cshtml, .html, .css
        for ext in (".razor", ".cshtml", ".html", ".css"):
            self.assertIn(ext, dg.CODE_EXTS)

        # 2. _count_logical_lines preserves # and * lines in C/Rust/Swift while stripping # in Python
        c_code = "#include <stdio.h>\n#define LIMIT 10\n/* block\n * doc\n */\nint f(int *p) {\n*p = LIMIT;\n// comment\nreturn *p;\n}\n"
        c_sloc = dg._count_logical_lines(c_code, Counter(), 8, ext=".c")
        self.assertEqual(c_sloc, 5)  # #include, #define, int f..., *p = LIMIT;, return *p;
        rs_code = "#[derive(Debug)]\n#[test]\nfn check(v: &mut i32) {\n*v += 1;\n// ignored\n}\n"
        rs_sloc = dg._count_logical_lines(rs_code, Counter(), 8, ext=".rs")
        self.assertEqual(rs_sloc, 4)  # #[derive], #[test], fn check, *v += 1;
        py_code = "# python comment\nx = 1\n\"\"\"doc\nline\n\"\"\"\ny = x + 2\n"
        py_sloc = dg._count_logical_lines(py_code, Counter(), 8, ext=".py")
        self.assertEqual(py_sloc, 2)

        # 3. COMPONENT_WIRING_PATTERNS rejects bare 9000 / bare s3, accepts real minio/s3://
        self.assertIsNone(dg.COMPONENT_WIRING_PATTERNS["minio"].search("limit = 9000\ns3 = 'stage3'\n"))
        self.assertIsNotNone(dg.COMPONENT_WIRING_PATTERNS["minio"].search("endpoint = 's3://bucket/key'\n"))
        self.assertIsNone(dg.COMPONENT_WIRING_PATTERNS["clickhouse"].search("timeout_ms = 9000\n"))

        # 4. verify_real_trial_trajectory avoids double counting top-level summary + per-turn tokens
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            trial_json = {
                "model": "claude-sonnet-4-5",
                "total_input_tokens": 4000,
                "total_output_tokens": 800,
                "duration_ms": 4000,
                "turns": [
                    {"turn": 1, "input_tokens": 1000, "output_tokens": 200, "wait_ms": 1000, "timestamp": "2026-12-30T01:00:00Z"},
                    {"turn": 2, "input_tokens": 1000, "output_tokens": 200, "wait_ms": 1000, "timestamp": "2026-12-30T01:02:13Z"},
                    {"turn": 3, "input_tokens": 1000, "output_tokens": 200, "wait_ms": 1000, "timestamp": "2026-12-30T01:05:41Z"},
                    {"turn": 4, "input_tokens": 1000, "output_tokens": 200, "wait_ms": 1000, "timestamp": "2026-12-30T01:09:18Z"},
                ],
            }
            _write_text(root / "audit/model_trial_log.json", json.dumps(trial_json, indent=2))
            _write_text(
                root / "audit/model_trial_report.md",
                "# Trial Report\nModel: claude-sonnet-4-5 ran 4 turns against the real isolated stack.\n" + ("details " * 45),
            )
            errs, info = dg.verify_real_trial_trajectory(root, "B5")
            self.assertEqual(errs, [], msg=str(errs))
            self.assertEqual(info["trial_input_tokens"], 4000)
            self.assertEqual(info["trial_output_tokens"], 800)
            self.assertEqual(info["trial_duration_ms"], 4000.0)

    def test_run_audit_sh_enforces_weak_copyleft_and_real_telemetry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_text(root / "requirements.txt", "paramiko==3.4.0\n")
            _write_text(root / "src/app.py", "def ok():\n    return True\n")
            proc = run_cli(RUN_AUDIT_SH, [str(root)])
            self.assertNotEqual(proc.returncode, 0, msg="run_audit.sh must pass --fail-on-weak-copyleft")


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    raise SystemExit(0 if result.wasSuccessful() else 1)
