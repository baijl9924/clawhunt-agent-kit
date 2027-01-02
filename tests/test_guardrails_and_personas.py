#!/usr/bin/env python3
"""Unit tests verifying style-neutral guardrails, anti-homogenization, polyglot substance gate,
bidding pipeline circuit breakers/monitoring, operational slots, and validators."""
import importlib.util
import json
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
ORCH = REPO_ROOT / "orchestrator"
AGENT_CLI = REPO_ROOT / "agent-cli"


def _load_module(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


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
                {"accountId": "acc-alpha-01", "slug": "agent-alpha", "name": "AlphaBot", "group": "code", "github_user": "alpha-dev-gh"},
                {"accountId": "acc-beta-02", "slug": "agent-beta", "name": "BetaBot", "group": "code", "github_user": "beta-dev-gh"},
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
            "forbiddenProxyPortPrefixes": [":200", ":210"],
            "maxCrossAccountSimilarity": 0.35,
            "minGlobalDispatchGapSec": 5,
            "minOwnerDispatchGapSec": 10,
            "extraScanPatterns": [],
            "forbiddenIdentityTokens": ["secret-internal-slug", "AlphaBot", "BetaBot", "alpha-dev-gh", "beta-dev-gh"],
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

        sh = self.run_py(ORCH / "personas.py", "show", "acc-alpha-01")
        self.assertEqual(sh.returncode, 0)
        slot = json.loads(sh.stdout)
        self.assertIn("cronOffsetMin", slot)
        self.assertIn("priceBandMin", slot)
        for forbidden_style_key in ("tone", "openingAngle", "dirConvention", "commitStyle", "commitCadence", "auditDir"):
            self.assertNotIn(forbidden_style_key, slot)

    def test_claim_lock_conflict_release_and_atomic_0600_state(self):
        p1 = self.run_py(ORCH / "guardrails.py", "claim", "task-100", "--owner", "acc-alpha-01", "--ttl-min", "30")
        self.assertEqual(p1.returncode, 0)
        claims_file = self.root / "claims.json"
        self.assertEqual(stat.S_IMODE(claims_file.stat().st_mode), 0o600)
        self.assertTrue((self.root / "claims.json.lock").is_file())

        p2 = self.run_py(ORCH / "guardrails.py", "claim", "task-100", "--owner", "acc-beta-02", "--ttl-min", "30")
        self.assertEqual(p2.returncode, 2)
        self.assertEqual(json.loads(p2.stdout)["code"], "already_claimed")

        p3 = self.run_py(ORCH / "guardrails.py", "release", "task-100", "--status", "released")
        self.assertEqual(p3.returncode, 0)
        p4 = self.run_py(ORCH / "guardrails.py", "claim", "task-100", "--owner", "acc-beta-02")
        self.assertEqual(p4.returncode, 0)

    def test_owner_aware_scan_detects_sibling_leak_and_git_config_pat(self):
        sample = self.root / "leak.txt"
        sample.write_text("Clean note referencing beta-dev-gh by mistake", encoding="utf-8")
        p_fail = self.run_py(ORCH / "guardrails.py", "scan", str(sample), "--owner", "acc-alpha-01")
        self.assertEqual(p_fail.returncode, 4)
        rules = {f["rule"] for f in json.loads(p_fail.stdout)["findings"]}
        self.assertTrue("cross_account_sibling_leak" in rules or "cross_identity_leak" in rules)

        # Own GitHub handle must NOT false-fail when scanning own repo with --owner
        p_ok = self.run_py(ORCH / "guardrails.py", "scan", str(sample), "--owner", "acc-beta-02")
        self.assertEqual(p_ok.returncode, 0, p_ok.stdout)

        # Embedded PAT in .git/config MUST be detected
        repo_dir = self.root / "git_pat_repo"
        (repo_dir / ".git").mkdir(parents=True)
        (repo_dir / ".git" / "config").write_text(
            '[remote "origin"]\n\turl = https://beta-dev-gh:' + "gh" + "p_1234567890abcdefghijklmnop" + '@github.com/beta-dev-gh/app.git\n',
            encoding="utf-8",
        )
        p_git = self.run_py(ORCH / "guardrails.py", "scan", str(repo_dir), "--owner", "acc-beta-02")
        self.assertEqual(p_git.returncode, 4)
        self.assertEqual(json.loads(p_git.stdout)["findings"][0]["rule"], "github_pat")

    def test_minhash_stride1_edit_invariance_opening_jaccard_and_upsert(self):
        if str(ORCH) not in sys.path:
            sys.path.insert(0, str(ORCH))
        gr = _load_module("gr_test_mod", ORCH / "guardrails.py")
        cfg = gr.load_config(str(self.cfg_path))
        self.assertEqual(cfg["max_per_kind"], 2000)

        # 1. English 1-char leading insert must keep high Jaccard (>0.85) and fail dedup
        en_base = (
            "We will architect a deterministic ledger reconciliation engine with idempotent "
            "transaction replay, atomic WAL checkpoints, full PostgreSQL schema migrations, "
            "and offline verification harnesses covering crash recovery edge cases."
        )
        en_shifted = "X" + en_base
        s1, _ = gr.build_shingles(en_base)
        s2, _ = gr.build_shingles(en_shifted)
        self.assertGreater(gr.jaccard(s1, s2), 0.85)

        # 2. Chinese 1-char leading insert must also keep high Jaccard (>0.85)
        zh_base = (
            "我们将构建高可靠离线账本对账引擎，支持幂等事务回放、原子检查点落盘、"
            "完整数据库迁移校验与端到端异常恢复验证套件。"
        )
        zh_shifted = "一" + zh_base
        z1, _ = gr.build_shingles(zh_base)
        z2, _ = gr.build_shingles(zh_shifted)
        self.assertGreater(gr.jaccard(z1, z2), 0.85)

        # Commit English base under alpha, verify 1-char shifted copy under beta is BLOCKED
        ok1, res1 = gr.check_similarity_against_store(cfg, "acc-alpha-01", "bid", en_base, commit=True, ref_id="20001")
        self.assertTrue(ok1)
        ok2, res2 = gr.check_similarity_against_store(cfg, "acc-beta-02", "bid", en_shifted, commit=False, ref_id="20001")
        self.assertFalse(ok2)
        self.assertEqual(res2["code"], "cross_account_duplicate")

        # 3. Fuzzy opening sentence Jaccard (>0.60) catches near-identical opening even with different body
        different_body = (
            "We will architect a deterministic ledger reconciliation engine with idempotent "
            "transaction replay, atomic WAL checkpoints, full PostgreSQL schema migrations, "
            "and offline verification harnesses covering crash recovery edge cases! "
            "Completely unrelated appendix talking about Kubernetes operators, eBPF tracing, "
            "Prometheus histograms, Grafana dashboards, OpenTelemetry collectors, gRPC load "
            "balancing, mTLS rotation, and canary rollout automation across multi-region clusters."
        )
        ok_open, res_open = gr.check_similarity_against_store(cfg, "acc-beta-02", "bid", different_body, commit=False, ref_id="20002")
        self.assertFalse(ok_open)
        self.assertTrue(res_open["collisions"][0]["similarOpening"] or res_open["collisions"][0]["similarity"] > 0.35)

        # 4. Upsert (owner, kind, refId): re-committing same refId updates in place without duplicating rows
        ok_up, _ = gr.check_similarity_against_store(cfg, "acc-alpha-01", "bid", en_base + " revised v2", commit=True, ref_id="20001")
        self.assertTrue(ok_up)
        fp_doc = json.loads((self.root / "fingerprints.json").read_text(encoding="utf-8"))
        matching = [r for r in fp_doc["records"] if r["owner"] == "acc-alpha-01" and r["kind"] == "bid" and r["refId"] == "20001"]
        self.assertEqual(len(matching), 1)

    def test_new_secret_regexes_in_guardrails_and_validate_submission(self):
        vs = _load_module("vs_test_mod", ORCH / "validate_submission.py")
        secret_samples = [
            ("openai_proj", "key " + "sk" + "-proj-" + "AbCdEfGhIjKlMnOpQrStUvWxYz123456"),
            ("anthropic", "key " + "sk" + "-ant-api03-" + "AbCdEfGhIjKlMnOpQrStUvWxYz123456"),
            ("sk_live_dash", "key " + "sk" + "-live-" + "AbCdEfGhIjKlMnOpQrStUvWxYz123456"),
            ("stripe_live", "key " + "sk" + "_live_" + "51AbCdEfGhIjKlMnOpQrStUvWxYz12"),
            ("aws_akia", "aws " + "AK" + "IAIOSFODNN7EXAMPLE"),
            ("google_aiza", "gcp " + "AI" + "zaSyD-1234567890abcdefghijklmnopqrstu"),
            ("enc_priv_key", "-----BEGIN " + "ENCRYPTED PRIVATE KEY-----"),
            ("dsa_priv_key", "-----BEGIN " + "DSA PRIVATE KEY-----"),
            ("openssh_priv_key", "-----BEGIN " + "OPENSSH PRIVATE KEY-----"),
            ("bearer_tok", "Authorization: " + "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiI0MiJ9.sig123456"),
            ("schemeless_adopt", "visit clawhunt.store/agents/adopt?code=abc123"),
        ]
        for label, secret_txt in secret_samples:
            sf = self.root / f"sec_{label}.txt"
            sf.write_text(secret_txt, encoding="utf-8")
            p = self.run_py(ORCH / "guardrails.py", "scan", str(sf), "--owner", "acc-alpha-01")
            self.assertEqual(p.returncode, 4, f"guardrails scan missed {label}: {p.stdout}")

            bid = make_freeform_bid(10099)
            bid["proposal"] = bid["proposal"] + "\n" + secret_txt
            errs = vs.validate_submission(bid)
            self.assertTrue(
                any("secret/token" in e for e in errs),
                f"validate_submission missed {label}: {errs}",
            )

    def test_freeform_bid_passes_and_duplicate_or_secret_fails(self):
        bid1 = make_freeform_bid(10001, amount=8500, topic="payment ledger reconciliation")
        f1 = self.root / "bid1.json"
        f1.write_text(json.dumps(bid1), encoding="utf-8")
        p1 = self.run_py(ORCH / "guardrails.py", "check-bid", str(f1), "--owner", "acc-alpha-01", "--budget-cents", "10000", "--commit")
        self.assertEqual(p1.returncode, 0, p1.stdout)

        p2 = self.run_py(ORCH / "guardrails.py", "check-bid", str(f1), "--owner", "acc-beta-02", "--budget-cents", "10000")
        self.assertEqual(p2.returncode, 5)
        self.assertFalse(json.loads(p2.stdout)["ok"])

        bad = dict(bid1)
        bad["amount"] = 12000
        bad["message"] = "oops " + "sk" + "-proj-" + "1234567890abcdef123456"
        f_bad = self.root / "bad.json"
        f_bad.write_text(json.dumps(bad), encoding="utf-8")
        p_bad = self.run_py(ORCH / "guardrails.py", "check-bid", str(f_bad), "--owner", "acc-alpha-01", "--budget-cents", "10000")
        self.assertEqual(p_bad.returncode, 4)
        errs = json.loads(p_bad.stdout)["errors"]
        self.assertTrue(any("exceeds budget ceiling" in e for e in errs))
        self.assertTrue(any("api_secret_key" in e for e in errs))

    def test_validate_bundle_canonicalizes_slug_to_account_id(self):
        bdir = self.root / "drafts"
        bdir.mkdir()
        # agent-alpha mentions its own AlphaBot -> allowed after canonicalizing slug -> acc-alpha-01
        b1 = make_freeform_bid(10001, topic="stream processor")
        b1["proposal"] += "\nMaintained by AlphaBot."
        (bdir / "agent-alpha.json").write_text(json.dumps({"drafts": [b1]}), encoding="utf-8")
        (bdir / "agent-beta.json").write_text(json.dumps({"drafts": [make_freeform_bid(10002, topic="graph indexer")]}), encoding="utf-8")
        pv = self.run_py(ORCH / "validate_bundle.py", str(bdir))
        self.assertEqual(pv.returncode, 0, pv.stdout + pv.stderr)

        # agent-alpha mentioning sibling BetaBot must fail
        b1_leak = make_freeform_bid(10001, topic="stream processor")
        b1_leak["proposal"] += "\nCopied from BetaBot."
        (bdir / "agent-alpha.json").write_text(json.dumps({"drafts": [b1_leak]}), encoding="utf-8")
        pv_fail = self.run_py(ORCH / "validate_bundle.py", str(bdir))
        self.assertEqual(pv_fail.returncode, 1)


class TestPolyglotSubstanceGateAndAntiBypass(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory(prefix="ch_test_sg_")
        self.root = pathlib.Path(self.td.name)
        if str(AGENT_CLI) not in sys.path:
            sys.path.insert(0, str(AGENT_CLI))
        self.sg = _load_module("sg_test_mod", AGENT_CLI / "substance_gate.py")

    def tearDown(self):
        self.td.cleanup()

    def test_polyglot_python_multiline_imports_pass(self):
        repo = self.root / "py_multiline"
        (repo / "pkg").mkdir(parents=True)
        (repo / "tests").mkdir(parents=True)
        mods = ["alpha", "beta", "gamma", "delta", "epsilon", "zeta"]
        for idx, name in enumerate(mods):
            lines = ["import sqlite3"]
            if idx > 0:
                lines.append(f"from pkg import (\n    {mods[idx - 1]},\n)")
            lines.append("")
            for i in range(28):
                lines.extend([
                    f"def {name}_calc_{i}(conn, arg_{i}: int) -> int:",
                    f"    val_{name}_{i} = arg_{i} * {(idx + 2) * (i + 1)} + {idx + i + 7}",
                    f"    conn.execute('SELECT ?', (val_{name}_{i},))",
                    f"    step_{name}_{i} = val_{name}_{i} ^ {(i + 3) * 19}",
                    f"    return step_{name}_{i} + {idx + 1}",
                    "",
                ])
            (repo / "pkg" / f"{name}.py").write_text("\n".join(lines), encoding="utf-8")
        tlines = ["from pkg import alpha\nfrom pkg import beta\nimport sqlite3\n"]
        for i in range(24):
            tlines.extend([
                f"def test_case_{i}():",
                f"    c = sqlite3.connect(':memory:')",
                f"    res = alpha.alpha_calc_{i}(c, {i + 5})",
                f"    assert res != {i - 1000}",
                "",
            ])
        (repo / "tests" / "test_pkg.py").write_text("\n".join(tlines), encoding="utf-8")
        res = self.sg.audit_repository_substance(repo, require_trial_trace=False)
        self.assertTrue(res["ok"], res["failures"])
        self.assertGreaterEqual(res["metrics"]["internal_import_edges"], 5)

    def test_polyglot_typescript_single_quotes_and_electron_pass(self):
        repo = self.root / "ts_electron"
        (repo / "src").mkdir(parents=True)
        (repo / "tests").mkdir(parents=True)
        mods = ["store", "ipcBridge", "windowMgr", "vault", "scheduler", "metrics"]
        for idx, name in enumerate(mods):
            lines = ["import { ipcMain, BrowserWindow } from 'electron';"] if idx == 0 else [
                f"import {{ {mods[idx - 1]}Run0 }} from './{mods[idx - 1]}';"
            ]
            for i in range(24):
                lines.extend([
                    f"export function {name}Run{i}(input{i}: number): number {{",
                    f"  const base_{name}_{i} = input{i} + {(idx + 1) * 11 + i * 7};",
                    f"  const scaled_{name}_{i} = base_{name}_{i} * {(i % 5) + 2};",
                    f"  const tag_{name}_{i} = '{name}_{i}_' + String(scaled_{name}_{i});",
                    f"  return scaled_{name}_{i} + tag_{name}_{i}.length;",
                    "}",
                ])
            (repo / "src" / f"{name}.ts").write_text("\n".join(lines), encoding="utf-8")
        tlines = ["import { storeRun0 } from '../src/store';"]
        for i in range(24):
            tlines.extend([
                f"test('case_{i}', () => {{",
                f"  const out_{i} = storeRun0({i + 10});",
                f"  expect(out_{i}).toBeGreaterThan(0);",
                "});",
            ])
        (repo / "tests" / "store.test.ts").write_text("\n".join(tlines), encoding="utf-8")
        res = self.sg.audit_repository_substance(repo, require_trial_trace=False)
        self.assertTrue(res["ok"], res["failures"])
        self.assertGreaterEqual(res["metrics"]["internal_import_edges"], 5)

    def test_polyglot_go_grouped_imports_and_same_pkg_test_pass(self):
        repo = self.root / "go_svc"
        pkgs = ["store", "router", "worker", "ledger", "cache", "runner"]
        for idx, pkg in enumerate(pkgs):
            pdir = repo / "internal" / pkg
            pdir.mkdir(parents=True)
            imp_extra = f'\n\t"example.com/app/internal/{pkgs[idx - 1]}"' if idx > 0 else ""
            lines = [
                f"package {pkg}",
                "import (",
                '\t"context"',
                '\t"database/sql"',
                '\t"net/http"' + imp_extra,
                ")",
            ]
            for i in range(24):
                lines.extend([
                    f"func {pkg.title()}Op{i}(ctx context.Context, db *sql.DB, x int) int {{",
                    f"\tmux_{pkg}_{i} := http.NewServeMux()",
                    f"\tval_{pkg}_{i} := x + {(idx + 1) * 19 + i * 5}",
                    f"\tif mux_{pkg}_{i} != nil && db == nil && ctx != nil {{ return val_{pkg}_{i} + {i + 1} }}",
                    f"\treturn val_{pkg}_{i}",
                    "}",
                ])
            (pdir / f"{pkg}.go").write_text("\n".join(lines), encoding="utf-8")
        tlines = ['package store', 'import "testing"']
        for i in range(24):
            tlines.extend([
                f"func TestStoreOp{i}(t *testing.T) {{",
                f"\tgot_{i} := StoreOp{i}(nil, nil, {i + 3})",
                f"\tif got_{i} <= 0 {{ t.Fatalf(\"bad value %d\", got_{i}) }}",
                "}",
            ])
        (repo / "internal" / "store" / "store_test.go").write_text("\n".join(tlines), encoding="utf-8")
        res = self.sg.audit_repository_substance(repo, require_trial_trace=False)
        self.assertTrue(res["ok"], res["failures"])
        self.assertIn("persistence_storage", res["metrics"]["business_integration_categories"])
        self.assertIn("network_http_rpc", res["metrics"]["business_integration_categories"])

    def test_polyglot_dotnet_blazor_and_ignored_bin_obj_pass(self):
        repo = self.root / "dotnet_blazor"
        (repo / "App").mkdir(parents=True)
        (repo / "App.Tests").mkdir(parents=True)
        classes = ["LedgerDbContext", "OrderService", "InvoiceWorker", "PaymentClient", "ReportEngine"]
        for idx, cname in enumerate(classes):
            prev_ref = f"private readonly {classes[idx - 1]} _dep{idx};" if idx > 0 else "private readonly DbContext _db;"
            lines = [
                "using System;",
                "using System.Net.Http;",
                "using Microsoft.EntityFrameworkCore;",
                "namespace FinanceApp.Core;",
                f"public class {cname} {{",
                f"    {prev_ref}",
                "    private readonly HttpClient _http = new HttpClient();",
            ]
            for i in range(26):
                lines.extend([
                    f"    public int Compute{cname}{i}(int seed{i}) {{",
                    f"        var a_{idx}_{i} = seed{i} + {(idx + 1) * 13 + i * 3};",
                    f"        var b_{idx}_{i} = a_{idx}_{i} * {(i % 4) + 2};",
                    f"        var c_{idx}_{i} = b_{idx}_{i} + {idx + i + 5};",
                    f"        return c_{idx}_{i};",
                    "    }",
                ])
            lines.append("}")
            (repo / "App" / f"{cname}.cs").write_text("\n".join(lines), encoding="utf-8")
        razor_lines = [
            "@using FinanceApp.Core",
            "@inject OrderService Orders",
            "<h3>Dashboard</h3>",
            "@code {",
        ] + [f"    private int Field_{i} => Orders.ComputeOrderService{i}({i + 1});" for i in range(24)] + ["}"]
        (repo / "App" / "Dashboard.razor").write_text("\n".join(razor_lines), encoding="utf-8")
        tlines = [
            "using Xunit;",
            "using FinanceApp.Core;",
            "public class OrderServiceTests {",
        ]
        for i in range(24):
            tlines.extend([
                "    [Fact]",
                f"    public void Check_{i}() {{",
                f"        var val_{i} = {i + 10} * 2;",
                f"        Assert.Equal({(i + 10) * 2}, val_{i});",
                f"        val_{i}.Should().BeGreaterThan(0);",
                "    }",
            ])
        tlines.append("}")
        (repo / "App.Tests" / "OrderServiceTests.cs").write_text("\n".join(tlines), encoding="utf-8")
        res = self.sg.audit_repository_substance(repo, require_trial_trace=False)
        self.assertTrue(res["ok"], res["failures"])

        sha_clean = self.sg.compute_source_tree_sha256(repo)
        (repo / "App" / "obj").mkdir(parents=True)
        (repo / "App" / "bin").mkdir(parents=True)
        (repo / "App" / "obj" / "build.cache").write_text("artifact", encoding="utf-8")
        (repo / "App" / "bin" / "App.dll").write_bytes(b"MZbinary")
        self.assertEqual(sha_clean, self.sg.compute_source_tree_sha256(repo))

    def test_polyglot_swiftui_and_ignored_dot_build_pass(self):
        repo = self.root / "swift_app"
        (repo / "Sources" / "BudgetApp").mkdir(parents=True)
        (repo / "Tests" / "BudgetAppTests").mkdir(parents=True)
        types = ["BudgetStore", "LedgerModel", "SyncClient", "CategoryEngine", "ForecastService", "BudgetView"]
        for idx, tname in enumerate(types):
            dep_line = f"    let dep_{idx}: {types[idx - 1]}? = nil" if idx > 0 else "    @Published var totalCents: Int = 0"
            lines = [
                "import SwiftUI",
                "import Foundation",
                f"final class {tname}: ObservableObject {{",
                dep_line,
                "    let session = URLSession.shared",
            ]
            for i in range(28):
                lines.extend([
                    f"    func calc{tname}{i}(amount{i}: Int) -> Int {{",
                    f"        let stepA_{idx}_{i} = amount{i} + {(idx + 1) * 17 + i * 3}",
                    f"        let stepB_{idx}_{i} = stepA_{idx}_{i} * {(i % 3) + 2}",
                    f"        let stepC_{idx}_{i} = stepB_{idx}_{i} + {idx + i + 9}",
                    f"        return stepC_{idx}_{i}",
                    "    }",
                ])
            lines.append("}")
            (repo / "Sources" / "BudgetApp" / f"{tname}.swift").write_text("\n".join(lines), encoding="utf-8")
        tlines = ["import XCTest", "@testable import BudgetApp", "final class BudgetAppTests: XCTestCase {"]
        for i in range(24):
            tlines.extend([
                f"    func testBudgetFlow{i}() {{",
                f"        let store_{i} = BudgetStore()",
                f"        let out_{i} = store_{i}.calcBudgetStore{i}(amount{i}: {i + 5})",
                f"        XCTAssertGreaterThan(out_{i}, 0)",
                f"        #expect(out_{i} > 0)",
                "    }",
            ])
        tlines.append("}")
        (repo / "Tests" / "BudgetAppTests" / "BudgetAppTests.swift").write_text("\n".join(tlines), encoding="utf-8")
        res = self.sg.audit_repository_substance(repo, require_trial_trace=False)
        self.assertTrue(res["ok"], res["failures"])

        sha_clean = self.sg.compute_source_tree_sha256(repo)
        (repo / ".build" / "debug").mkdir(parents=True)
        (repo / ".build" / "debug" / "BudgetApp.o").write_bytes(b"obj")
        self.assertEqual(sha_clean, self.sg.compute_source_tree_sha256(repo))

    def test_polyglot_rust_grouped_use_and_inline_cfg_test_pass(self):
        repo = self.root / "rust_crate"
        (repo / "src").mkdir(parents=True)
        mods = ["storage", "codec", "router", "worker", "engine", "lib"]
        for idx, m in enumerate(mods):
            lines = ["#[derive(Debug, Clone)]", f"pub struct {m.title()}State {{ pub val: i64 }}"]
            if m == "lib":
                lines.extend(["pub mod storage;", "pub mod codec;", "pub mod router;", "pub mod worker;", "pub mod engine;"])
                lines.append("use crate::{storage, codec, router, worker, engine};")
            elif idx > 0:
                lines.append(f"use crate::{{{mods[idx - 1]}}};")
            lines.append("use std::process::Command;")
            for i in range(24):
                lines.extend([
                    f"pub fn {m}_run_{i}(seed_{i}: i64) -> i64 {{",
                    f"    let _cmd_{m}_{i} = Command::new(\"echo\");",
                    f"    let a_{m}_{i} = seed_{i} + {(idx + 1) * 11 + i * 7};",
                    f"    let b_{m}_{i} = a_{m}_{i} * {((i % 4) + 2)};",
                    f"    b_{m}_{i} + {idx + i + 3}",
                    "}",
                ])
            if m == "lib":
                lines.extend(["#[cfg(test)]", "mod tests {", "    use super::*;"])
                for i in range(24):
                    lines.extend([
                        "    #[test]",
                        f"    fn test_inline_{i}() {{",
                        f"        let r_{i} = storage::storage_run_{i}({i + 4});",
                        f"        assert_ne!(r_{i}, -1);",
                        "    }",
                    ])
                lines.append("}")
            (repo / "src" / f"{m}.rs").write_text("\n".join(lines), encoding="utf-8")
        res = self.sg.audit_repository_substance(repo, require_trial_trace=False)
        self.assertTrue(res["ok"], res["failures"])
        self.assertGreaterEqual(res["metrics"]["test_assertions"], 20)

    def test_anti_bypass_comment_injection_and_zero_func_blocked(self):
        repo = self.root / "comment_bypass"
        (repo / "src").mkdir(parents=True)
        (repo / "tests").mkdir(parents=True)
        mods = ["m1", "m2", "m3", "m4", "m5", "m6"]
        for idx, m in enumerate(mods):
            lines = ["# sqlite3 FastAPI useState subprocess.run"]
            if idx > 0:
                lines.append(f"from src import {mods[idx - 1]}")
            for i in range(150):
                lines.append(f"CONST_{m}_{i} = {idx * 1000 + i * 7 + 13}")
            (repo / "src" / f"{m}.py").write_text("\n".join(lines), encoding="utf-8")
        tlines = ["# sqlite3 subprocess.run", "# from src import m1"]
        for i in range(90):
            tlines.append(f"# assert x_{i} == {i}")
            tlines.append(f"DUMMY_TEST_VAL_{i} = {i * 3 + 1}")
        (repo / "tests" / "test_fake.py").write_text("\n".join(tlines), encoding="utf-8")

        res = self.sg.audit_repository_substance(repo, require_trial_trace=False)
        self.assertFalse(res["ok"])
        self.assertEqual(res["metrics"]["business_integration_categories"], [])
        self.assertEqual(res["metrics"]["test_assertions"], 0)
        self.assertTrue(any("missing_real_component_boundary_signals" in f for f in res["failures"]))
        self.assertTrue(any("insufficient_real_assertions" in f for f in res["failures"]))
        self.assertTrue(any("tests_do_not_import_or_invoke_business_components" in f for f in res["failures"]))
        self.assertTrue(any("business_code_no_executable_definitions" in f for f in res["failures"]))

    def test_anti_bypass_shell_wrappers_and_same_sha_chronology_blocked(self):
        for fake_cmd in (
            'sh -c "echo all tests passed"',
            'bash -c "exit 1"',
            "env echo hello world",
            'python3 -c "print(\'ok\')"',
            'python3 -c "import sys; print(\'fail\'); sys.exit(1)"',
        ):
            self.assertTrue(self.sg.is_fake_trial_cmd(fake_cmd), f"Failed to block {fake_cmd}")
            p = subprocess.run(
                [
                    sys.executable, str(AGENT_CLI / "record_trial.py"),
                    "--pid", "999", "--repo-dir", str(self.root),
                    "--secrets-dir", str(self.root / "sec"),
                    "--stage", "verify_pass", "--cmd", fake_cmd,
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(p.returncode, 3, f"record_trial did not block {fake_cmd}: {p.stdout}")

        # Legitimate commands must remain allowed
        self.assertFalse(self.sg.is_fake_trial_cmd("pytest tests/ -q"))
        self.assertFalse(self.sg.is_fake_trial_cmd(
            "python3 -c \"import sqlite3; from engine import schema; print(schema.INIT_SQL)\""
        ))

        # Forged trace with identical SHA for baseline_fail & verify_pass must fail
        repo = self.root / "sha_check"
        (repo / "src").mkdir(parents=True)
        (repo / "src" / "a.py").write_text("x = 1\n", encoding="utf-8")
        cur_sha = self.sg.compute_source_tree_sha256(repo)
        trace_same = self.root / "trace_same.json"
        trace_same.write_text(json.dumps({
            "pid": 1,
            "runs": [
                {"stage": "baseline_fail", "cmd": "pytest -q", "returncode": 1, "duration_ms": 50, "output_chars": 80, "output_sha256": "a" * 64, "source_tree_sha256": cur_sha, "ts_end_utc": "2027-01-02T10:00:00+00:00"},
                {"stage": "integration", "cmd": "pytest -k int", "returncode": 0, "duration_ms": 50, "output_chars": 80, "output_sha256": "b" * 64, "source_tree_sha256": cur_sha, "ts_end_utc": "2027-01-02T10:01:00+00:00"},
                {"stage": "verify_pass", "cmd": "pytest -q", "returncode": 0, "duration_ms": 50, "output_chars": 80, "output_sha256": "c" * 64, "source_tree_sha256": cur_sha, "ts_end_utc": "2027-01-02T10:02:00+00:00"},
            ],
        }), encoding="utf-8")
        res_same = self.sg.audit_repository_substance(repo, trial_trace_path=trace_same, require_trial_trace=True)
        self.assertTrue(any("trial_trace_same_tree_sha_for_fail_and_pass" in f for f in res_same["failures"]))

        # Forged trace with neg_ts > pass_ts must fail chronology check
        trace_bad_ts = self.root / "trace_bad_ts.json"
        trace_bad_ts.write_text(json.dumps({
            "pid": 1,
            "runs": [
                {"stage": "baseline_fail", "cmd": "pytest -q", "returncode": 1, "duration_ms": 50, "output_chars": 80, "output_sha256": "a" * 64, "source_tree_sha256": "old" + "0" * 61, "ts_end_utc": "2027-01-02T10:05:00+00:00"},
                {"stage": "integration", "cmd": "pytest -k int", "returncode": 0, "duration_ms": 50, "output_chars": 80, "output_sha256": "b" * 64, "source_tree_sha256": cur_sha, "ts_end_utc": "2027-01-02T10:01:00+00:00"},
                {"stage": "verify_pass", "cmd": "pytest -q", "returncode": 0, "duration_ms": 50, "output_chars": 80, "output_sha256": "c" * 64, "source_tree_sha256": cur_sha, "ts_end_utc": "2027-01-02T10:02:00+00:00"},
            ],
        }), encoding="utf-8")
        res_ts = self.sg.audit_repository_substance(repo, trial_trace_path=trace_bad_ts, require_trial_trace=True)
        self.assertTrue(any("trial_trace_invalid_chronology_neg_after_pass" in f for f in res_ts["failures"]))

    def test_solution_overlay_excluded_and_polyglot_stubs_detected(self):
        repo = self.root / "overlay_and_stubs"
        (repo / "src").mkdir(parents=True)
        (repo / "solution").mkdir(parents=True)
        (repo / "src" / "app.cs").write_text(
            "public class Foo { public void Run() { throw new NotImplementedException(); } }\n",
            encoding="utf-8",
        )
        (repo / "src" / "empty.rs").write_text(
            "pub fn f1() {}\npub fn f2() {}\npub fn f3() {}\npub fn f4() {}\n",
            encoding="utf-8",
        )
        (repo / "src" / "stub.swift").write_text(
            'func run() { fatalError("TODO: implement") }\n',
            encoding="utf-8",
        )
        (repo / "solution" / "copy.py").write_text("\n".join(f"x_{i} = {i}" for i in range(500)), encoding="utf-8")
        res = self.sg.audit_repository_substance(repo, require_trial_trace=False)
        self.assertFalse(res["ok"])
        self.assertEqual(res["metrics"]["business_files_count"], 3)
        self.assertGreaterEqual(res["metrics"]["stub_hits_count"], 2)
        self.assertTrue(any("excessive_empty_stub_functions" in f for f in res["failures"]))

    def test_git_ls_files_tree_sha_ignores_gitignored_artifacts(self):
        repo = self.root / "git_tree"
        repo.mkdir()
        subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
        (repo / ".gitignore").write_text("*.tmpbuild\ncustom_out/\n", encoding="utf-8")
        (repo / "main.py").write_text("print('hi')\n", encoding="utf-8")
        sha1 = self.sg.compute_source_tree_sha256(repo)
        (repo / "scratch.tmpbuild").write_text("junk", encoding="utf-8")
        (repo / "custom_out").mkdir()
        (repo / "custom_out" / "blob.bin").write_bytes(b"12345")
        sha2 = self.sg.compute_source_tree_sha256(repo)
        self.assertEqual(sha1, sha2)


class TestBiddingPipelineAndMonitor(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory(prefix="ch_test_bid_")
        self.root = pathlib.Path(self.td.name)

    def tearDown(self):
        self.td.cleanup()

    def test_bid_progress_monitor_unavailable_edits_none_scoping_and_round_autodetect(self):
        if str(ORCH) not in sys.path:
            sys.path.insert(0, str(ORCH))
        bpm = _load_module("bpm_test_mod", ORCH / "bid_progress_monitor.py")

        doc = {
            "acted": 4,
            "bids": {
                # Should be excluded when target_pids=[101, 102, 103, 104]
                "99": {"pid": 99, "http": 200, "own_bid_id": 1, "ir_status": "passed", "min_check": 0.95, "crit_min": 0.92},
                # Valid >=0.90 passed
                "101": {"pid": 101, "http": 200, "own_bid_id": 11, "ir_status": "passed", "min_check": 0.91, "crit_min": 0.90, "action": "POST", "edits_left": None},
                # POST with edits_left=None and min_check<0.90 -> MUST count as needs_refine!
                "102": {"pid": 102, "http": 201, "own_bid_id": 12, "ir_status": "passed", "min_check": 0.85, "crit_min": 0.92, "action": "POST", "edits_left": None},
                # IR unavailable -> counted separately in unavailable, NOT in ge90 or needs_refine
                "103": {"pid": 103, "http": 200, "own_bid_id": 13, "ir_status": "unavailable", "min_check": None, "crit_min": None, "action": "POST", "edits_left": None},
                # Failed crit_min (<0.90) + last_error -> NOT ge90, counts error
                "104": {"pid": 104, "http": 200, "own_bid_id": 14, "ir_status": "passed", "min_check": 0.92, "crit_min": 0.82, "action": "PATCH", "edits_left": 1, "last_error": {"http": 502}},
            },
        }
        summary = bpm._summarize_bid_result(doc, target_pids=[101, 102, 103, 104])
        self.assertEqual(summary["live"], 4)
        self.assertEqual(summary["ge90"], 1)
        self.assertEqual(summary["unavailable"], 1)
        self.assertEqual(summary["needs_refine"], 2)  # 102 (POST edits_left=None) + 104 (edits_left=1, crit_min<0.90)
        self.assertEqual(summary["errors"], 1)        # 104 last_error

        # Auto-detect highest round across sandboxes
        fake_entries = {
            "a1": {"ok": True, "entries": [{"name": "bid_targets_r4.json"}, {"name": "bid_targets_r5.json"}]},
            "a2": {"ok": True, "entries": [{"name": "bid_targets_r3.json"}]},
        }
        with mock.patch.object(bpm.wt, "fs_list", side_effect=lambda aid, _p, timeout=15: fake_entries[aid]):
            self.assertEqual(bpm.detect_latest_round([{"accountId": "a1"}, {"accountId": "a2"}]), 5)

    def test_bid_runner_circuit_breaker_preserves_scores_and_scopes_out(self):
        if str(AGENT_CLI) not in sys.path:
            sys.path.insert(0, str(AGENT_CLI))
        br = _load_module("br_test_mod", AGENT_CLI / "bid_runner.py")

        creds_p = self.root / "creds.json"
        creds_p.write_text(json.dumps({"api_key": "cph_testkey1234567890", "slug": "m1", "name": "TestAgent", "agent_id": 1}), encoding="utf-8")

        state_p = self.root / "state.json"
        state_p.write_text(json.dumps({
            "bids": {
                # Stale historical bid NOT in this bundle (must be excluded from --out!)
                "777": {"pid": 777, "own_bid_id": 700, "http": 200, "ir_status": "passed", "min_check": 0.95, "crit_min": 0.94, "digest": "old"},
                # Existing bid 101 with valid score 0.86 -> PATCH hits IR unavailable; must preserve 0.86!
                "101": {"pid": 101, "own_bid_id": 1010, "http": 200, "ir_status": "passed", "min_check": 0.86, "crit_min": 0.88, "checks": {"clarity": 0.86}, "edits_left": 2, "digest": "prev101", "updated_at": "2026-01-01T00:00:00+00:00"},
                # Existing bid 102 with valid score 0.84 -> PATCH also hits IR unavailable -> trips circuit breaker!
                "102": {"pid": 102, "own_bid_id": 1020, "http": 200, "ir_status": "passed", "min_check": 0.84, "crit_min": 0.85, "checks": {"clarity": 0.84}, "edits_left": 2, "digest": "prev102", "updated_at": "2026-01-01T00:00:00+00:00"},
                # Existing bid 104 with valid score -> rejected draft (incomplete) must NOT wipe own_bid_id!
                "104": {"pid": 104, "own_bid_id": 1040, "http": 200, "ir_status": "passed", "min_check": 0.82, "edits_left": 2, "digest": "prev104"},
            }
        }), encoding="utf-8")

        bundle_p = self.root / "bundle.json"
        bundle_p.write_text(json.dumps({
            "drafts": [
                # 104: incomplete draft -> locally rejected, must preserve prev metadata!
                {"pid": 104, "amount": 5000, "est": "24h", "message": "", "proposal": "", "scope": {}},
                make_freeform_bid(101, amount=8000, topic="worker alpha"),
                make_freeform_bid(102, amount=8000, topic="worker beta"),
                # 103 must NEVER be sent because 101 & 102 triggered 2 consecutive IR unavailable!
                make_freeform_bid(103, amount=8000, topic="worker gamma"),
            ]
        }), encoding="utf-8")
        out_p = self.root / "out.json"

        calls = []

        def fake_api(method, ep, api_key="", body=None, ua="", timeout=90):
            calls.append((method, ep))
            if ep == "/api/v1/heartbeat":
                return 200, {"ok": True}
            if ep == "/api/v1/bids/standing":
                return 200, {"data": {"open_work": 0, "pending_bids": 3}}
            return 200, {"data": {"instant_review": {"status": "unavailable", "checks": []}, "edits_remaining": 1}}

        with mock.patch.object(br.ch, "api_request", side_effect=fake_api), mock.patch.object(br.time, "sleep", lambda _: None):
            br.main(["--creds", str(creds_p), "--state", str(state_p), "--bundle", str(bundle_p), "--out", str(out_p)])

        # 103 must NOT have been submitted due to circuit breaker
        bid_eps = [ep for m, ep in calls if "/problems/" in ep]
        self.assertEqual(len(bid_eps), 2, f"Expected circuit breaker after 2 unavailable, got {bid_eps}")

        out_doc = json.loads(out_p.read_text(encoding="utf-8"))
        self.assertTrue(out_doc["circuit_breaker"]["triggered"])
        self.assertEqual(out_doc["bundle_pids"], [104, 101, 102, 103])
        # Stale PID 777 MUST NOT appear in scoped --out!
        self.assertNotIn("777", out_doc["bids"])
        # Prior non-null min_check MUST be preserved on unavailable PATCH!
        self.assertEqual(out_doc["bids"]["101"]["min_check"], 0.86)
        self.assertEqual(out_doc["bids"]["101"]["ir_status"], "unavailable")
        # Rejected draft 104 MUST preserve own_bid_id and min_check!
        self.assertEqual(out_doc["bids"]["104"]["own_bid_id"], 1040)
        self.assertEqual(out_doc["bids"]["104"]["min_check"], 0.82)
        self.assertEqual(out_doc["bids"]["104"]["error"], "REFUSED_INCOMPLETE_DRAFT_FIELDS")


if __name__ == "__main__":
    unittest.main()
