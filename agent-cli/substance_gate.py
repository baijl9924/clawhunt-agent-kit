#!/usr/bin/env python3
"""Hard code-level engineering substance gates for ClawHunt deliveries.

Enforces three non-bypassable, layout-agnostic verification gates:
  1. Baseline Business Source Code Floor:
     - Minimum effective business LOC (>= 800, excluding blanks, comments, docs, configs,
       tests/verifiers, and duplicate reference-solution trees) across >= 6 business modules.
     - Anti-padding line-uniqueness floor (>= 55% unique non-trivial lines).
     - Anti-stub AST/pattern check (blocks NotImplementedError, todo!(), unimplemented!(),
       and excessive empty pass/... stub functions).
  2. Real Component Integration:
     - Minimum cross-module internal dependency wiring (>= 4 internal edges across >= 3 modules).
     - Real runtime/component boundary integration signals (persistence/DB, HTTP/RPC/IPC,
       state/UI dataflow, or process/runtime/engine pipelines).
     - Real verifier/test floor (>= 80 effective test LOC, >= 5 assertions, blocks mock-dominated
       fake tests that stub out core integration).
  3. Verifiable Trial-Execution Trajectory (`trial_trace_{pid}.json`):
     - Recorded by `record_trial.py` from real subprocess executions (blocks echo/true/cat fakes).
     - Requires >= 3 real execution steps, including >= 1 negative/baseline failure run (`rc != 0`,
       proving the verifier rejects the unpatched baseline) AND >= 1 final passing run (`rc == 0`)
       whose `source_tree_sha256` matches the exact current repository tree byte-for-byte.
"""
from __future__ import annotations

import ast
import hashlib
import json
import pathlib
import re
from datetime import datetime, timezone

HARD_MIN_BUSINESS_FILES = 6
HARD_MIN_BUSINESS_LOC = 800
HARD_MIN_TEST_LOC = 80
HARD_MIN_INTERNAL_EDGES = 4
HARD_MIN_TRIAL_RUNS = 3

IGNORED_DIRS = {
    ".git",
    "node_modules",
    "__pycache__",
    ".venv",
    "venv",
    "env",
    "vendor",
    "dist",
    "build",
    "out",
    "target",
    ".next",
    ".nuxt",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "coverage",
    ".gradle",
    ".dart_tool",
}

SOURCE_EXTS = {
    ".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".vue", ".svelte",
    ".go", ".rs", ".java", ".kt", ".kts", ".c", ".h", ".cc", ".cpp", ".hpp",
    ".cs", ".rb", ".php", ".swift", ".dart", ".scala", ".ex", ".exs",
    ".sql", ".graphql", ".proto",
}

BASELINE_DIR_NAMES = {"workspace", "baseline", "initial", "starter", "starter_workspace", "base_repo", "problem_repo"}
SOLUTION_DIR_NAMES = {"solution", "reference", "reference_solution", "gold", "answer", "patched"}

TEST_DIR_NAMES = {
    "test", "tests", "__tests__", "spec", "specs", "verifier", "verifiers",
    "eval", "evaluation", "e2e", "integration_tests", "fixtures", "mocks",
}

TRIVIAL_SYNTAX_LINES = {"{", "}", "};", ")", ");", "]", "];", "else:", "try:", "finally:", "begin", "end"}

STUB_PATTERNS = [
    ("not_implemented_exc", re.compile(r"\braise\s+NotImplementedError\b")),
    ("rust_todo_macro", re.compile(r"\b(?:todo|unimplemented)!\s*\(")),
    ("explicit_todo_stub", re.compile(r"(?:#|//|/\*)\s*(?:TODO|FIXME)\s*[:\-]?\s*(?:implement|stub|placeholder|fill\s+in)\b", re.I)),
    ("js_not_implemented", re.compile(r"throw\s+new\s+Error\(\s*['\"]not\s+implemented", re.I)),
]

INTEGRATION_SIGNALS = {
    "persistence_storage": re.compile(
        r"\b(?:sqlite3|psycopg|asyncpg|mysql|pymysql|redis|sqlalchemy|prisma|typeorm|sequelize|knex|"
        r"ActiveRecord|Eloquent|DB::|gorm|sqlx|rusqlite|rocksdb|leveldb|CREATE\s+TABLE|SELECT\s+.+\s+FROM|"
        r"INSERT\s+INTO|BEGIN\s+TRANSACTION|IndexedDB)\b",
        re.I,
    ),
    "network_http_rpc": re.compile(
        r"\b(?:FastAPI|APIRouter|Flask| Blueprint|django\.urls| aiohttp|httpx|Starlette| actix_web|axum::|"
        r"gin\.Engine|http\.HandleFunc|express\(\)|Fastify|Hono|Route::(?:get|post|put|delete)|"
        r"ActionController|WebSocket|grpc|socket\.socket|urllib\.request|fetch\()",
        re.I,
    ),
    "ui_state_dataflow": re.compile(
        r"\b(?:defineStore|Pinia|Vuex|useReducer|useContext|useState|useEffect|ChangeNotifier|StatefulWidget|"
        r"BlocProvider|watchEffect|computed\(|addEventListener|FormData|router\.push)\b",
    ),
    "runtime_pipeline_engine": re.compile(
        r"\b(?:subprocess\.(?:run|Popen)|asyncio\.(?:gather|Queue|create_task)|ThreadPoolExecutor|"
        r"multiprocessing|queue\.Queue|tokio::spawn|goroutine|chan\s+|ast\.parse| tokenize|hmac\.compare_digest|"
        r"hashlib\.|tempfile\.TemporaryDirectory|fcntl\.flock)\b",
    ),
}

MOCK_PATTERN = re.compile(
    r"\b(?:unittest\.mock|MagicMock|AsyncMock|@patch(?:\.object)?|mocker\.patch|jest\.mock|vi\.mock|"
    r"sinon\.(?:stub|mock)|Mockery::mock|allow_any_instance_of)\b"
)

ASSERT_PATTERN = re.compile(
    r"\b(?:assert\s+|self\.assert[A-Z]\w*|expect\s*\(|assert_[a-z0-9_]+\s*\(|assertEquals|assertTrue|"
    r"assertNotNull|require\.(?:NoError|Equal)|t\.(?:Fatalf|Errorf)|should\s+|assert!\(|assert_eq!\()",
)

FAKE_TRIAL_CMD_RE = re.compile(
    r"^\s*(?:echo|printf|true|:|cat|ls|pwd|whoami|date|sleep|exit\s+0)\b",
    re.I,
)


def _is_ignored(rel_parts: tuple[str, ...]) -> bool:
    return any(p in IGNORED_DIRS or p.startswith(".git") for p in rel_parts)


def is_test_or_verifier_path(rel_parts: tuple[str, ...]) -> bool:
    lower_parts = [p.lower() for p in rel_parts]
    if any(p in TEST_DIR_NAMES for p in lower_parts[:-1]):
        return True
    fn = lower_parts[-1]
    stem = pathlib.PurePosixPath(fn).stem
    if (
        fn.startswith("test_")
        or stem.endswith("_test")
        or stem.endswith("_spec")
        or ".test." in fn
        or ".spec." in fn
        or "verifier" in stem
        or stem in ("conftest", "verify", "evaluate", "grader")
    ):
        return True
    return False


def is_patch_or_solution_overlay(rel_parts: tuple[str, ...], top_dirs: set[str]) -> bool:
    lower_parts = [p.lower() for p in rel_parts]
    fn = lower_parts[-1]
    if fn.endswith((".patch", ".diff")):
        return True
    # If the repo contains BOTH a baseline workspace dir AND a solution/reference dir,
    # exclude the solution dir from baseline business LOC so baseline cannot be hollow!
    has_baseline_dir = bool(top_dirs & BASELINE_DIR_NAMES)
    if has_baseline_dir and lower_parts[0] in SOLUTION_DIR_NAMES:
        return True
    if lower_parts[0] in ("patches", "reference_patch", "solution_patch"):
        return True
    return False


def compute_source_tree_sha256(repo_dir: pathlib.Path) -> str:
    """Deterministic SHA-256 over all non-ignored code, test, and config files in repo_dir."""
    h = hashlib.sha256()
    count = 0
    for fp in sorted(repo_dir.rglob("*")):
        if not fp.is_file():
            continue
        rel = fp.relative_to(repo_dir)
        if _is_ignored(rel.parts):
            continue
        if rel.name in ("SHA256SUMS", "checksums.sha256") or fp.suffix in (".pyc", ".sqlite3", ".db"):
            continue
        if fp.stat().st_size > 5 * 1024 * 1024:
            continue
        h.update(rel.as_posix().encode("utf-8"))
        h.update(b"\0")
        h.update(hashlib.sha256(fp.read_bytes()).digest())
        h.update(b"\n")
        count += 1
    h.update(f"files={count}".encode("utf-8"))
    return h.hexdigest()


def count_effective_lines(text: str, suffix: str) -> tuple[int, list[str]]:
    """Count non-blank, non-comment net effective code lines and return normalized lines."""
    in_block = False
    py_doc_delim = None
    effective = []

    for raw in text.splitlines():
        s = raw.strip()
        if not s:
            continue

        if suffix == ".py":
            if py_doc_delim:
                if py_doc_delim in s:
                    py_doc_delim = None
                continue
            if (s.startswith('"""') or s.startswith("'''")):
                delim = s[:3]
                if s.count(delim) == 1:
                    py_doc_delim = delim
                continue
            if s.startswith("#"):
                continue
        else:
            if in_block:
                if "*/" in s or "-->" in s:
                    in_block = False
                continue
            if s.startswith("/*"):
                if "*/" not in s[2:]:
                    in_block = True
                continue
            if s.startswith("<!--"):
                if "-->" not in s[4:]:
                    in_block = True
                continue
            if s.startswith(("//", "#")) or (suffix == ".sql" and s.startswith("--")):
                continue

        effective.append(s)
    return len(effective), effective


def _python_empty_func_stats(text: str) -> tuple[int, int]:
    try:
        tree = ast.parse(text)
    except Exception:
        return 0, 0
    total_funcs = 0
    stub_funcs = 0
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            decs = [ast.unparse(d) if hasattr(ast, "unparse") else "" for d in node.decorator_list]
            if any("abstractmethod" in d or "overload" in d for d in decs):
                continue
            body = list(node.body)
            if body and isinstance(body[0], ast.Expr) and isinstance(getattr(body[0], "value", None), ast.Constant) and isinstance(body[0].value.value, str):
                body = body[1:]
            total_funcs += 1
            if not body:
                stub_funcs += 1
            elif len(body) == 1 and (
                isinstance(body[0], ast.Pass)
                or (isinstance(body[0], ast.Expr) and isinstance(getattr(body[0], "value", None), ast.Constant) and body[0].value.value is Ellipsis)
            ):
                if node.name not in ("__init__", "__post_init__"):
                    stub_funcs += 1
    return total_funcs, stub_funcs


def _extract_import_tokens(text: str, suffix: str) -> set[str]:
    tokens = set()
    if suffix == ".py":
        for m in re.finditer(r"^\s*(?:from\s+([A-Za-z0-9_\.]+)\s+import\s+([A-Za-z0-9_,\s\*]+)|import\s+([A-Za-z0-9_\.,\s]+))", text, re.M):
            if m.group(1):
                for part in m.group(1).split("."):
                    if part:
                        tokens.add(part)
                for item in m.group(2).split(","):
                    tok = item.strip().split(" ")[0].strip()
                    if tok and tok != "*":
                        tokens.add(tok)
            elif m.group(3):
                for seg in m.group(3).split(","):
                    base = seg.strip().split(" ")[0]
                    for part in base.split("."):
                        if part:
                            tokens.add(part)
    else:
        for m in re.finditer(r"""(?:from|require\(|import\s+|use\s+|#include\s+)[\s\(\"]*([A-Za-z0-9_./:@\\-]+)""", text):
            raw_ref = m.group(1).strip()
            for part in re.split(r"[/\\.:@]+", raw_ref):
                if part and part not in ("src", "app", "lib", "pkg", "internal", "js", "ts", "py", "php", "rb"):
                    tokens.add(part)
    return tokens


def audit_repository_substance(
    repo_dir: pathlib.Path,
    *,
    trial_trace_path: pathlib.Path | None = None,
    min_business_files: int = HARD_MIN_BUSINESS_FILES,
    min_business_loc: int = HARD_MIN_BUSINESS_LOC,
    min_test_loc: int = HARD_MIN_TEST_LOC,
    min_internal_edges: int = HARD_MIN_INTERNAL_EDGES,
    require_trial_trace: bool = True,
) -> dict:
    min_business_files = max(HARD_MIN_BUSINESS_FILES, int(min_business_files))
    min_business_loc = max(HARD_MIN_BUSINESS_LOC, int(min_business_loc))
    min_test_loc = max(HARD_MIN_TEST_LOC, int(min_test_loc))
    min_internal_edges = max(HARD_MIN_INTERNAL_EDGES, int(min_internal_edges))

    failures = []
    top_dirs = {p.name.lower() for p in repo_dir.iterdir() if p.is_dir() and p.name not in IGNORED_DIRS} if repo_dir.is_dir() else set()

    business_files = []
    test_files = []
    business_loc = 0
    test_loc = 0
    nontrivial_biz_lines = []
    stub_hits = []
    py_total_funcs = 0
    py_stub_funcs = 0
    biz_texts = {}
    test_texts = {}

    for fp in sorted(repo_dir.rglob("*")):
        if not fp.is_file():
            continue
        rel = fp.relative_to(repo_dir)
        if _is_ignored(rel.parts):
            continue
        suf = fp.suffix.lower()
        if suf not in SOURCE_EXTS or fp.stat().st_size > 2 * 1024 * 1024:
            continue
        txt = fp.read_text(encoding="utf-8", errors="ignore")
        loc, eff_lines = count_effective_lines(txt, suf)
        if loc == 0:
            continue

        if is_test_or_verifier_path(rel.parts):
            test_files.append(rel.as_posix())
            test_loc += loc
            test_texts[rel.as_posix()] = txt
            continue

        if is_patch_or_solution_overlay(rel.parts, top_dirs):
            continue

        business_files.append(rel.as_posix())
        business_loc += loc
        biz_texts[rel.as_posix()] = (suf, txt)
        for ln in eff_lines:
            if ln not in TRIVIAL_SYNTAX_LINES and len(ln) >= 6:
                nontrivial_biz_lines.append(ln)

        for lbl, pat in STUB_PATTERNS:
            if pat.search(txt):
                stub_hits.append(f"{rel.as_posix()}:{lbl}")
        if suf == ".py":
            tf, sf = _python_empty_func_stats(txt)
            py_total_funcs += tf
            py_stub_funcs += sf

    # --- GATE 1: BASELINE BUSINESS SOURCE CODE FLOOR ---
    if len(business_files) < min_business_files:
        failures.append(f"business_files_below_floor: {len(business_files)} < {min_business_files}")
    if business_loc < min_business_loc:
        failures.append(f"business_loc_below_floor: {business_loc} < {min_business_loc}")

    unique_ratio = 1.0
    if nontrivial_biz_lines:
        unique_ratio = round(len(set(nontrivial_biz_lines)) / len(nontrivial_biz_lines), 3)
        if len(nontrivial_biz_lines) >= 100 and unique_ratio < 0.55:
            failures.append(f"business_code_repetitive_padding: unique_ratio={unique_ratio} < 0.55")

    if stub_hits:
        failures.append(f"business_code_stubs_detected: {stub_hits[:5]}")
    if py_stub_funcs > 3 or (py_total_funcs >= 6 and (py_stub_funcs / max(1, py_total_funcs)) > 0.15):
        failures.append(f"excessive_empty_stub_functions: {py_stub_funcs}/{py_total_funcs}")

    # --- GATE 2: REAL COMPONENT INTEGRATION ---
    module_stems = {}
    for rel_p in business_files:
        pp = pathlib.PurePosixPath(rel_p)
        stem = pp.stem
        if stem in ("__init__", "index", "mod", "main"):
            parent_name = pp.parent.name
            if parent_name and parent_name != ".":
                module_stems.setdefault(parent_name, set()).add(rel_p)
        if len(stem) >= 3:
            module_stems.setdefault(stem, set()).add(rel_p)

    internal_edges = set()
    connected_modules = set()
    biz_signal_cats = set()
    for rel_p, (suf, txt) in biz_texts.items():
        toks = _extract_import_tokens(txt, suf)
        for tok in toks:
            targets = module_stems.get(tok) or set()
            for tgt in targets:
                if tgt != rel_p:
                    internal_edges.add((rel_p, tgt))
                    connected_modules.add(rel_p)
                    connected_modules.add(tgt)
        for cat, pat in INTEGRATION_SIGNALS.items():
            if pat.search(txt):
                biz_signal_cats.add(cat)

    if len(internal_edges) < min_internal_edges or len(connected_modules) < 3:
        failures.append(
            f"insufficient_cross_module_wiring: edges={len(internal_edges)} (min {min_internal_edges}), "
            f"connected_modules={len(connected_modules)} (min 3)"
        )
    if not biz_signal_cats:
        failures.append("missing_real_component_boundary_signals_in_business_code")

    # Verifier / Integration Test Check
    if not test_files or test_loc < min_test_loc:
        failures.append(f"verifier_or_test_loc_below_floor: files={len(test_files)}, loc={test_loc} < {min_test_loc}")

    total_asserts = 0
    total_mocks = 0
    test_imports_biz = False
    test_signal_cats = set()
    for rel_t, t_txt in test_texts.items():
        total_asserts += len(ASSERT_PATTERN.findall(t_txt))
        total_mocks += len(MOCK_PATTERN.findall(t_txt))
        t_suf = pathlib.PurePosixPath(rel_t).suffix.lower()
        t_toks = _extract_import_tokens(t_txt, t_suf)
        if any(tok in module_stems for tok in t_toks):
            test_imports_biz = True
        # Subprocess / HTTP / CLI black-box verifiers also count as exercising business code
        if re.search(r"\b(?:subprocess\.|httpx\.|requests\.|TestClient|supertest|artisan\s+|rails\s+|go\s+test|cargo\s+test)\b", t_txt):
            test_imports_biz = True
        for cat, pat in INTEGRATION_SIGNALS.items():
            if pat.search(t_txt):
                test_signal_cats.add(cat)

    if test_files and not test_imports_biz:
        failures.append("tests_do_not_import_or_invoke_business_components")
    if total_asserts < 5:
        failures.append(f"insufficient_real_assertions_in_tests: {total_asserts} < 5")
    if total_mocks > 0 and (total_mocks > max(2, int(total_asserts * 0.4)) and not test_signal_cats):
        failures.append(f"mock_dominated_tests_without_real_integration: mocks={total_mocks}, asserts={total_asserts}")

    # --- GATE 3: VERIFIABLE TRIAL-EXECUTION TRAJECTORY ---
    current_tree_sha = compute_source_tree_sha256(repo_dir)
    trace_summary = {
        "required": require_trial_trace,
        "present": False,
        "valid_runs": 0,
        "has_negative_baseline": False,
        "has_passing_final": False,
        "tree_sha_matched": False,
        "current_tree_sha256": current_tree_sha,
    }
    if require_trial_trace:
        if trial_trace_path is None or not trial_trace_path.is_file():
            failures.append("missing_trial_trace_file: run scripts/record_trial.py to record real execution trajectory")
        else:
            trace_summary["present"] = True
            try:
                tdoc = json.loads(trial_trace_path.read_text(encoding="utf-8"))
                runs = tdoc.get("runs") if isinstance(tdoc, dict) else None
                if not isinstance(runs, list):
                    runs = []
                valid_runs = []
                for r in runs:
                    if not isinstance(r, dict):
                        continue
                    cmd_s = str(r.get("cmd") or "").strip()
                    if not cmd_s or FAKE_TRIAL_CMD_RE.search(cmd_s):
                        continue
                    dur = float(r.get("duration_ms") or 0)
                    out_c = int(r.get("output_chars") or 0)
                    if dur <= 0 or out_c < 10 or not r.get("output_sha256") or not r.get("source_tree_sha256"):
                        continue
                    valid_runs.append(r)

                trace_summary["valid_runs"] = len(valid_runs)
                if len(valid_runs) < HARD_MIN_TRIAL_RUNS:
                    failures.append(f"trial_trace_steps_below_floor: {len(valid_runs)} < {HARD_MIN_TRIAL_RUNS}")

                neg_runs = [
                    r for r in valid_runs
                    if int(r.get("returncode", 0)) != 0
                    and str(r.get("stage") or "") in ("baseline_fail", "red", "negative_control", "explore")
                ]
                pass_runs = [
                    r for r in valid_runs
                    if int(r.get("returncode", -1)) == 0
                    and str(r.get("stage") or "") in ("verify_pass", "green", "integration")
                    and int(r.get("output_chars") or 0) >= 30
                ]
                trace_summary["has_negative_baseline"] = len(neg_runs) > 0
                trace_summary["has_passing_final"] = len(pass_runs) > 0

                if not neg_runs:
                    failures.append("trial_trace_missing_baseline_red_run: must record verifier failing (rc!=0) on unpatched baseline")
                if not pass_runs:
                    failures.append("trial_trace_missing_passing_green_run: must record verifier passing (rc==0) on final implementation")
                else:
                    latest_pass = pass_runs[-1]
                    matched = (latest_pass.get("source_tree_sha256") == current_tree_sha)
                    trace_summary["tree_sha_matched"] = matched
                    trace_summary["latest_pass_tree_sha256"] = latest_pass.get("source_tree_sha256")
                    trace_summary["latest_pass_cmd"] = latest_pass.get("cmd")
                    if not matched:
                        failures.append(
                            "trial_trace_stale_tree_mismatch: repository files changed after last passing trial run; re-run record_trial.py --stage verify_pass"
                        )
            except Exception as exc:
                failures.append(f"trial_trace_corrupt: {str(exc)[:180]}")

    return {
        "ok": len(failures) == 0,
        "failures": failures,
        "metrics": {
            "business_files_count": len(business_files),
            "business_effective_loc": business_loc,
            "business_unique_line_ratio": unique_ratio,
            "stub_hits_count": len(stub_hits),
            "py_stub_functions": f"{py_stub_funcs}/{py_total_funcs}",
            "internal_import_edges": len(internal_edges),
            "connected_business_modules": len(connected_modules),
            "business_integration_categories": sorted(biz_signal_cats),
            "test_files_count": len(test_files),
            "test_effective_loc": test_loc,
            "test_assertions": total_asserts,
            "test_mocks": total_mocks,
            "test_integration_categories": sorted(test_signal_cats),
            "trial_trace": trace_summary,
        },
    }
