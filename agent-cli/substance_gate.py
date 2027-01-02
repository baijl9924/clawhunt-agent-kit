#!/usr/bin/env python3
"""Hard code-level engineering substance gates for ClawHunt deliveries.

Enforces three non-bypassable, layout-agnostic verification gates:
  1. Baseline Business Source Code Floor:
     - Minimum effective business LOC (>= 800, excluding blanks, comments, docs, configs,
       tests/verifiers, and duplicate reference-solution trees) across >= 6 business modules.
     - Anti-padding line-uniqueness floor (>= 55% unique non-trivial lines).
     - Anti-stub AST/pattern check (blocks NotImplementedError, NotImplementedException,
       todo!(), unimplemented!(), fatalError("TODO"), and excessive empty stub functions).
  2. Real Component Integration:
     - Minimum cross-module internal dependency wiring (>= 4 internal edges across >= 3 modules),
       supporting Python (AST), JS/TS, Go, Rust, C#/Blazor, SwiftUI, and JVM/C-family stacks.
     - Real runtime/component boundary integration signals matched strictly on comment-stripped
       code (persistence/DB, HTTP/RPC/IPC, state/UI dataflow, or process/runtime/engine pipelines).
     - Real verifier/test floor (>= 80 effective test LOC, >= 5 real assertions on stripped code,
       blocks mock-dominated fake tests that stub out core integration).
  3. Verifiable Trial-Execution Trajectory (`trial_trace_{pid}.json`):
     - Recorded by `record_trial.py` from real subprocess executions (blocks echo/true/cat,
       env-wrapped fakes, sh -c/bash -c shell wrappers, and trivial python -c print/exit fakes).
     - Requires >= 3 real execution steps, including >= 1 negative/baseline failure run (`rc != 0`,
       proving the verifier rejects the unpatched baseline) AND >= 1 final passing run (`rc == 0`)
       with strictly earlier negative timestamp (`neg_ts < pass_ts`), distinct source tree SHA
       (`neg_tree_sha != pass_tree_sha`), and exact match to the current repository tree SHA-256.
"""
from __future__ import annotations

import ast
import hashlib
import io
import json
import pathlib
import re
import shlex
import subprocess
import tokenize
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
    ".build",
    "bin",
    "obj",
    ".swiftpm",
    "DerivedData",
    "out",
    "target",
    ".next",
    ".nuxt",
    ".vite",
    ".turbo",
    ".coverage",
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
    ".cs", ".razor", ".cshtml", ".rb", ".php", ".swift", ".dart", ".scala",
    ".ex", ".exs", ".sql", ".graphql", ".proto", ".html", ".css",
}

HASH_COMMENT_EXTS = {
    ".py", ".rb", ".sh", ".bash", ".zsh", ".ex", ".exs", ".pl", ".r", ".yml", ".yaml", ".toml",
}

BASELINE_DIR_NAMES = {"workspace", "baseline", "initial", "starter", "starter_workspace", "base_repo", "problem_repo"}
SOLUTION_DIR_NAMES = {"solution", "reference", "reference_solution", "gold", "answer", "patched"}

TEST_DIR_NAMES = {
    "test", "tests", "__tests__", "spec", "specs", "verifier", "verifiers",
    "eval", "evaluation", "e2e", "integration_tests", "fixtures", "mocks",
    "unit_tests", "unittests", "testutils",
}

TRIVIAL_SYNTAX_LINES = {
    "{", "}", "};", ")", ");", "]", "];", "else:", "try:", "finally:", "begin", "end",
    "else {", "} else {", "});", "});",
}

CODE_STUB_PATTERNS = [
    ("not_implemented_exc", re.compile(r"\braise\s+NotImplementedError\b")),
    ("rust_todo_macro", re.compile(r"\b(?:todo|unimplemented)!\s*\(")),
    ("js_not_implemented", re.compile(r"throw\s+new\s+Error\(\s*['\"]not\s+implemented", re.I)),
    ("cs_not_implemented", re.compile(r"\bthrow\s+new\s+NotImplementedException\b")),
    ("swift_fatal_todo", re.compile(r"""\bfatalError\s*\(\s*["'][^"']*(?:todo|not\s+implemented|unimplemented|stub)""", re.I)),
    ("go_panic_todo", re.compile(r"""\bpanic\s*\(\s*["'][^"']*(?:todo|not\s+implemented|unimplemented|stub)""", re.I)),
    ("java_unsupported_stub", re.compile(r"""\bthrow\s+new\s+UnsupportedOperationException\s*\(\s*(?:\)|["'][^"']*(?:todo|not\s+implemented|stub))""", re.I)),
]

RAW_STUB_PATTERNS = [
    ("explicit_todo_stub", re.compile(r"(?:#|//|/\*)\s*(?:TODO|FIXME)\s*[:\-]?\s*(?:implement|stub|placeholder|fill\s+in)\b", re.I)),
]

STUB_PATTERNS = CODE_STUB_PATTERNS + RAW_STUB_PATTERNS

INTEGRATION_SIGNALS = {
    "persistence_storage": re.compile(
        r"(?:\b(?:sqlite3|psycopg|asyncpg|mysql|pymysql|redis|sqlalchemy|prisma|typeorm|sequelize|knex|"
        r"ActiveRecord|Eloquent|DB::|gorm|sqlx|rusqlite|diesel::|sea_orm|sled::|rocksdb|leveldb|"
        r"CREATE\s+TABLE|SELECT\s+.+\s+FROM|INSERT\s+INTO|BEGIN\s+TRANSACTION|IndexedDB|localStorage|"
        r"better-sqlite3|MongoClient|Dapper|NHibernate|DbContext|EntityFrameworkCore|"
        r"SwiftData|CoreData|NSManagedObject|ModelContainer|NSPersistentContainer|UserDefaults)\b|"
        r"database/sql|@Model\b)",
        re.I,
    ),
    "network_http_rpc": re.compile(
        r"(?:\b(?:FastAPI|APIRouter|Flask|Blueprint|django\.urls|aiohttp|httpx|Starlette|actix_web|axum::|"
        r"reqwest::|hyper::|tonic::|warp::|rocket::|gin\.Engine|http\.HandleFunc|http\.NewServeMux|"
        r"http\.ListenAndServe|chi\.NewRouter|echo\.New|fiber\.New|express\(\)|Fastify|Hono|"
        r"Route::(?:get|post|put|delete)|ActionController|WebSocket|grpc|socket\.socket|urllib\.request|"
        r"WebApplication|ControllerBase|MapGet|MapPost|MapPut|MapDelete|HttpClient|SignalR|HubConnection|"
        r"Kestrel|GrpcChannel|URLSession|WKWebView|ipcMain|ipcRenderer|contextBridge|BrowserWindow)\b|"
        r"\bfetch\s*\(|net/http)",
        re.I,
    ),
    "ui_state_dataflow": re.compile(
        r"(?:\b(?:defineStore|Pinia|Vuex|useReducer|useContext|useState|useEffect|useMemo|useCallback|useRef|"
        r"createContext|createSlice|zustand|RecoilRoot|ChangeNotifier|StatefulWidget|BlocProvider|"
        r"watchEffect|computed\(|addEventListener|FormData|router\.push|SwiftUI|ObservableObject|"
        r"Combine|NavigationStack|ComponentBase|EventCallback|StateHasChanged|BrowserWindow|ipcRenderer|"
        r"writable\(|createSignal)\b|"
        r"@(?:Published|StateObject|ObservedObject|EnvironmentObject|State|Binding|Observable|inject|code)\b)",
    ),
    "runtime_pipeline_engine": re.compile(
        r"(?:\b(?:subprocess\.(?:run|Popen)|asyncio\.(?:gather|Queue|create_task)|ThreadPoolExecutor|"
        r"multiprocessing|queue\.Queue|tokio::(?:spawn|runtime|sync)|std::process::Command|rayon::|crossbeam|"
        r"sync\.(?:WaitGroup|Mutex)|context\.WithCancel|exec\.Command|chan\s+|ast\.parse|tokenize|"
        r"hmac\.compare_digest|hashlib\.|tempfile\.TemporaryDirectory|fcntl\.flock|child_process|"
        r"DispatchQueue|OperationQueue|TaskGroup|BackgroundService|IHostedService|Channel\.Create|"
        r"Task\.Run)\b|\bgo\s+func\b|\bProcess\s*\()",
    ),
}

MOCK_PATTERN = re.compile(
    r"\b(?:unittest\.mock|MagicMock|AsyncMock|@patch(?:\.object)?|mocker\.patch|jest\.mock|vi\.mock|"
    r"sinon\.(?:stub|mock)|Mockery::mock|allow_any_instance_of|Moq\.Mock)\b"
)

ASSERT_PATTERN = re.compile(
    r"(?:\b(?:assert\s+|self\.assert[A-Z]\w*|pytest\.raises\b|expect\s*\(|assert_[a-z0-9_]+\s*\(|"
    r"assert\.[a-zA-Z]\w*\s*\(|Assert\.[A-Z]\w*\s*\(|CollectionAssert\.\w+|StringAssert\.\w+|"
    r"assertEquals|assertTrue|assertFalse|assertNotNull|assertThat\s*\(|"
    r"require\.(?:NoError|Error|Equal|NotEqual|True|False|Nil|NotNil|Len|Contains)|"
    r"t\.(?:Fatalf|Errorf|Fatal|Error|Fail|FailNow)\b|should\s+|"
    r"XCTAssert\w*\s*\(|XCTFail\s*\()|"
    r"\.Should\s*\(|#expect\s*\(|#require\s*\(|"
    r"\b(?:debug_)?assert(?:_eq|_ne)?!\s*\()",
)

FAKE_TRIAL_CMD_RE = re.compile(
    r"^\s*(?:echo|printf|true|false|:|cat|ls|pwd|whoami|date|sleep|exit(?:\s+\d+)?)\b",
    re.I,
)

_SHELL_WRAPPER_RE = re.compile(r"^(?:sh|bash|zsh|dash|ksh|ash)$", re.I)
_TRIVIAL_ENV_WRAPPERS = {"env", "command", "exec", "nohup", "nice"}
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")
_TRIVIAL_PY_FUNCS = {"print", "exit", "quit", "sleep", "write", "flush", "len", "str", "repr", "int", "float", "bool"}
_TRIVIAL_PY_MODS = {"sys", "os", "time", "builtins"}


def _is_trivial_python_snippet(code: str) -> bool:
    """Return True if inline `python -c` code only prints/exits/sleeps without running real logic."""
    code = (code or "").strip()
    if not code:
        return True
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return bool(re.match(r"^\s*(?:import\s+(?:sys|os|time)\s*;\s*)*(?:print|sys\.exit|exit|raise\s+SystemExit|pass)\b", code))
    if not tree.body:
        return True
    has_non_trivial_import = False
    has_non_trivial_call = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root_mod = alias.name.split(".")[0]
                if root_mod not in _TRIVIAL_PY_MODS:
                    has_non_trivial_import = True
        elif isinstance(node, ast.ImportFrom):
            root_mod = (node.module or "").split(".")[0]
            if root_mod and root_mod not in _TRIVIAL_PY_MODS:
                has_non_trivial_import = True
            elif node.level > 0:
                has_non_trivial_import = True
        elif isinstance(node, ast.Call):
            fname = ""
            if isinstance(node.func, ast.Name):
                fname = node.func.id
            elif isinstance(node.func, ast.Attribute):
                fname = node.func.attr
            if fname not in _TRIVIAL_PY_FUNCS:
                has_non_trivial_call = True
    return not (has_non_trivial_import or has_non_trivial_call)


def _is_trivial_js_or_script_snippet(code: str) -> bool:
    code = (code or "").strip()
    if not code:
        return True
    if re.search(r"\b(?:require\s*\(|import\s+|from\s+['\"]|fetch\s*\(|assert|expect\s*\()", code):
        return False
    return bool(re.search(r"\b(?:console\.(?:log|error|warn)|process\.exit|print|puts|say|exit|die)\b", code))


def _is_fake_single_cmd(subcmd: str) -> bool:
    s = (subcmd or "").strip()
    if not s:
        return True
    if FAKE_TRIAL_CMD_RE.search(s):
        return True
    try:
        tokens = shlex.split(s, posix=True)
    except ValueError:
        tokens = s.split()
    if not tokens:
        return True

    # Strip leading VAR=val assignments and wrapper commands (env, timeout N, nice, nohup, etc.)
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if _ENV_ASSIGN_RE.match(tok):
            idx += 1
            continue
        base = pathlib.PurePosixPath(tok).name.lower()
        if base in _TRIVIAL_ENV_WRAPPERS:
            idx += 1
            while idx < len(tokens) and (tokens[idx].startswith("-") or _ENV_ASSIGN_RE.match(tokens[idx])):
                idx += 1
            continue
        if base == "timeout" and idx + 1 < len(tokens):
            idx += 1
            while idx < len(tokens) and tokens[idx].startswith("-"):
                idx += 1
            if idx < len(tokens):
                idx += 1  # duration argument
            continue
        break

    if idx >= len(tokens):
        return True

    cmd_tok = tokens[idx]
    cmd_base = pathlib.PurePosixPath(cmd_tok).name.lower()
    rest = tokens[idx + 1:]

    if FAKE_TRIAL_CMD_RE.match(cmd_base + (" " + " ".join(rest) if rest else "")):
        return True

    # Reject sh -c / bash -c / zsh -c / dash -c shell wrappers
    if _SHELL_WRAPPER_RE.match(cmd_base):
        for rtok in rest:
            if rtok.startswith("-") and "c" in rtok[1:] and not rtok.startswith("--"):
                return True
        if not rest:
            return True

    # Reject trivial inline python -c "print..." / python3 -c "import sys; sys.exit(1)"
    if re.match(r"^(?:python(?:\d+(?:\.\d+)*)?|pypy3?)$", cmd_base):
        for i, rtok in enumerate(rest):
            if rtok == "-c" and i + 1 < len(rest):
                return _is_trivial_python_snippet(rest[i + 1])
            if rtok.startswith("-c") and len(rtok) > 2:
                return _is_trivial_python_snippet(rtok[2:])

    # Reject trivial inline node -e / perl -e / ruby -e / php -r
    if cmd_base in ("node", "deno", "bun", "perl", "ruby", "php"):
        flag = "-r" if cmd_base == "php" else "-e"
        for i, rtok in enumerate(rest):
            if rtok == flag and i + 1 < len(rest):
                return _is_trivial_js_or_script_snippet(rest[i + 1])

    return False


def is_fake_trial_cmd(cmd: str) -> bool:
    """Return True if cmd is empty, a trivial built-in fake, a shell wrapper (sh -c/bash -c),
    an env-wrapped fake (env echo), or a trivial python -c print/exit stub."""
    s = (cmd or "").strip()
    if not s:
        return True
    if _is_fake_single_cmd(s):
        return True
    # Split top-level chained shell commands (&&, ||, ;) outside quotes
    parts = []
    buf = []
    in_sq = False
    in_dq = False
    esc = False
    i = 0
    while i < len(s):
        ch = s[i]
        if esc:
            buf.append(ch)
            esc = False
            i += 1
            continue
        if ch == "\\" and not in_sq:
            buf.append(ch)
            esc = True
            i += 1
            continue
        if ch == "'" and not in_dq:
            in_sq = not in_sq
            buf.append(ch)
            i += 1
            continue
        if ch == '"' and not in_sq:
            in_dq = not in_dq
            buf.append(ch)
            i += 1
            continue
        if not in_sq and not in_dq:
            if s[i:i + 2] in ("&&", "||"):
                parts.append("".join(buf).strip())
                buf = []
                i += 2
                continue
            if ch == ";":
                parts.append("".join(buf).strip())
                buf = []
                i += 1
                continue
        buf.append(ch)
        i += 1
    if buf:
        parts.append("".join(buf).strip())
    non_empty = [p for p in parts if p]
    if not non_empty:
        return True
    if all(_is_fake_single_cmd(p) for p in non_empty):
        return True
    return False


def _is_ignored(rel_parts: tuple[str, ...]) -> bool:
    return any(
        p in IGNORED_DIRS or p.startswith(".git") or p.endswith(".egg-info")
        for p in rel_parts
    )


def is_test_or_verifier_path(rel_parts: tuple[str, ...]) -> bool:
    lower_parts = [p.lower() for p in rel_parts]
    for d in lower_parts[:-1]:
        if d in TEST_DIR_NAMES or d.endswith((".tests", ".test", "tests", "_test", "_tests", ".specs")):
            return True
    orig_fn = rel_parts[-1]
    fn = lower_parts[-1]
    orig_stem = pathlib.PurePosixPath(orig_fn).stem
    stem = pathlib.PurePosixPath(fn).stem
    suf = pathlib.PurePosixPath(fn).suffix
    if (
        fn.startswith("test_")
        or stem.endswith("_test")
        or stem.endswith("_tests")
        or stem.endswith("_spec")
        or ".test." in fn
        or ".spec." in fn
        or ".tests." in fn
        or "verifier" in stem
        or stem in ("conftest", "verify", "evaluate", "grader")
    ):
        return True
    # CamelCase polyglot test files: BudgetAppTests.swift, LedgerTests.cs, OrderServiceTest.java, RouterSpec.swift
    if len(orig_stem) > 4 and orig_stem.endswith(("Tests", "Test", "Spec", "Specs")):
        return True
    if suf in (".swift", ".cs", ".java", ".kt", ".kts", ".scala") and len(stem) > 5 and stem.endswith(("tests", "test", "spec")):
        return True
    return False


def is_patch_or_solution_overlay(
    rel_parts: tuple[str, ...],
    top_dirs: set[str],
    has_sibling_source: bool | None = None,
) -> bool:
    lower_parts = [p.lower() for p in rel_parts]
    fn = lower_parts[-1]
    if fn.endswith((".patch", ".diff")):
        return True
    if lower_parts[0] in ("patches", "reference_patch", "solution_patch"):
        return True
    # Exclude solution/reference overlay dirs whenever ANY sibling source directory exists
    # (prevents double-counting reference solutions alongside src/, app/, workspace/, etc.)
    if has_sibling_source is None:
        sibling_dirs = {
            d for d in top_dirs
            if d not in SOLUTION_DIR_NAMES
            and d not in TEST_DIR_NAMES
            and not d.endswith((".tests", ".test", "tests", ".specs"))
            and d not in ("docs", "doc", "audit", "verification", "reports", "checks", "eval_logs", "qa_artifacts", "scripts", ".github")
        }
        has_sibling_source = bool(top_dirs & BASELINE_DIR_NAMES) or bool(sibling_dirs)
    if has_sibling_source and lower_parts[0] in SOLUTION_DIR_NAMES:
        return True
    return False


def compute_source_tree_sha256(repo_dir: pathlib.Path) -> str:
    """Deterministic SHA-256 over all tracked + unignored non-artifact files in repo_dir."""
    repo_dir = pathlib.Path(repo_dir)
    candidates: list[pathlib.Path] = []
    used_git = False
    if (repo_dir / ".git").exists():
        try:
            proc = subprocess.run(
                ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"],
                cwd=repo_dir,
                capture_output=True,
                timeout=30,
            )
            if proc.returncode == 0:
                used_git = True
                seen_rel = set()
                for raw_rel in proc.stdout.split(b"\0"):
                    if not raw_rel:
                        continue
                    rel_str = raw_rel.decode("utf-8", errors="surrogateescape")
                    if rel_str in seen_rel:
                        continue
                    seen_rel.add(rel_str)
                    fp = repo_dir / rel_str
                    if fp.is_file() and not fp.is_symlink():
                        candidates.append(fp)
                candidates.sort(key=lambda p: p.relative_to(repo_dir).as_posix())
        except Exception:
            used_git = False

    if not used_git:
        candidates = sorted(
            (fp for fp in repo_dir.rglob("*") if fp.is_file() and not fp.is_symlink()),
            key=lambda p: p.relative_to(repo_dir).as_posix(),
        )

    h = hashlib.sha256()
    count = 0
    for fp in candidates:
        try:
            rel = fp.relative_to(repo_dir)
        except ValueError:
            continue
        if _is_ignored(rel.parts):
            continue
        if rel.name in ("SHA256SUMS", "checksums.sha256") or fp.suffix in (".pyc", ".sqlite3", ".db"):
            continue
        try:
            st = fp.stat()
        except OSError:
            continue
        if st.st_size > 5 * 1024 * 1024:
            continue
        h.update(rel.as_posix().encode("utf-8"))
        h.update(b"\0")
        h.update(hashlib.sha256(fp.read_bytes()).digest())
        h.update(b"\n")
        count += 1
    h.update(f"files={count}".encode("utf-8"))
    return h.hexdigest()


def _strip_python_comments_and_docstrings(text: str) -> str:
    """Strip Python # comments and module/class/function docstrings while preserving real code strings."""
    doc_starts: set[tuple[int, int]] = set()
    try:
        tree = ast.parse(text)
        for node in ast.walk(tree):
            if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                if node.body and isinstance(node.body[0], ast.Expr):
                    val = node.body[0].value
                    if isinstance(val, ast.Constant) and isinstance(val.value, str):
                        doc_starts.add((val.lineno, val.col_offset))
    except SyntaxError:
        pass

    try:
        out_lines: list[str] = []
        cur_line: list[str] = []
        prev_line = 1
        prev_col = 0
        for tok in tokenize.generate_tokens(io.StringIO(text).readline):
            ttype, tstr, (sline, scol), (eline, ecol), _ = tok
            if ttype == tokenize.ENDMARKER:
                break
            if ttype == tokenize.COMMENT:
                continue
            if ttype == tokenize.STRING and (sline, scol) in doc_starts:
                newlines = tstr.count("\n")
                for _ in range(newlines):
                    out_lines.append("".join(cur_line))
                    cur_line = []
                prev_line = eline
                prev_col = ecol
                continue
            if sline > prev_line:
                out_lines.append("".join(cur_line))
                for _ in range(sline - prev_line - 1):
                    out_lines.append("")
                cur_line = []
                prev_col = 0
            if ttype in (tokenize.NL, tokenize.NEWLINE):
                out_lines.append("".join(cur_line))
                cur_line = []
                prev_line = eline + 1
                prev_col = 0
                continue
            if ttype in (tokenize.INDENT, tokenize.DEDENT, tokenize.ENCODING):
                continue
            if scol > prev_col:
                cur_line.append(" " * min(scol - prev_col, 64))
            cur_line.append(tstr)
            prev_line = eline
            prev_col = ecol
        if cur_line:
            out_lines.append("".join(cur_line))
        return "\n".join(out_lines)
    except Exception:
        # Line-based fallback when source has syntax/token errors
        out = []
        doc_delim = None
        for raw in text.splitlines():
            s = raw.strip()
            if doc_delim:
                if doc_delim in s:
                    doc_delim = None
                out.append("")
                continue
            if s.startswith('"""') or s.startswith("'''"):
                d = s[:3]
                if s.count(d) == 1:
                    doc_delim = d
                out.append("")
                continue
            if s.startswith("#"):
                out.append("")
                continue
            # Strip trailing # outside naive quotes
            in_q = None
            cut = len(raw)
            for idx, ch in enumerate(raw):
                if in_q:
                    if ch == in_q and (idx == 0 or raw[idx - 1] != "\\"):
                        in_q = None
                else:
                    if ch in ("'", '"'):
                        in_q = ch
                    elif ch == "#":
                        cut = idx
                        break
            out.append(raw[:cut])
        return "\n".join(out)


def _strip_non_py_comments(text: str, suffix: str) -> str:
    """Strip comments for non-Python languages while preserving string literals and `#` directives
    in Rust/C/C++/Swift/C#/Go/JS/TS."""
    suf = suffix.lower()
    use_hash = suf in HASH_COMMENT_EXTS
    use_sql_dash = suf == ".sql"
    use_html = suf in (".html", ".vue", ".svelte", ".razor", ".cshtml")
    use_razor = suf in (".razor", ".cshtml")
    use_backtick = suf in (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".go")
    use_slash = suf not in (".rb", ".ex", ".exs", ".sql", ".html")
    is_rust = suf == ".rs"

    out: list[str] = []
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""

        # Razor block comment @* ... *@
        if use_razor and ch == "@" and nxt == "*":
            end = text.find("*@", i + 2)
            if end == -1:
                out.append("\n" * text[i:].count("\n"))
                break
            out.append("\n" * text[i:end + 2].count("\n"))
            i = end + 2
            continue

        # HTML comment <!-- ... -->
        if use_html and text[i:i + 4] == "<!--":
            end = text.find("-->", i + 4)
            if end == -1:
                out.append("\n" * text[i:].count("\n"))
                break
            out.append("\n" * text[i:end + 3].count("\n"))
            i = end + 3
            continue

        # Block comment /* ... */
        if (use_slash or suf == ".css" or suf == ".sql") and ch == "/" and nxt == "*":
            end = text.find("*/", i + 2)
            if end == -1:
                out.append("\n" * text[i:].count("\n"))
                break
            out.append("\n" * text[i:end + 2].count("\n"))
            i = end + 2
            continue

        # Line comment //
        if use_slash and ch == "/" and nxt == "/":
            end = text.find("\n", i + 2)
            if end == -1:
                break
            out.append("\n")
            i = end + 1
            continue

        # SQL line comment --
        if use_sql_dash and ch == "-" and nxt == "-":
            end = text.find("\n", i + 2)
            if end == -1:
                break
            out.append("\n")
            i = end + 1
            continue

        # Hash comment ONLY in hash-comment languages (never in Rust/C/C++/Swift/C#)
        if use_hash and ch == "#":
            end = text.find("\n", i + 1)
            if end == -1:
                break
            out.append("\n")
            i = end + 1
            continue

        # Double-quoted string literal
        if ch == '"':
            out.append(ch)
            i += 1
            while i < n:
                c = text[i]
                out.append(c)
                if c == "\\" and i + 1 < n:
                    out.append(text[i + 1])
                    i += 2
                    continue
                i += 1
                if c == '"':
                    break
            continue

        # Single-quoted string/char literal (Rust lifetimes like `'a` or `'static` are NOT strings!)
        if ch == "'":
            if is_rust:
                # Rust char literal: `'a'`, `'\n'`, `'\x7f'`, `'\u{1234}'`
                m_char = re.match(r"'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}|.)|[^'\\\n])'", text[i:i + 14])
                if m_char:
                    out.append(m_char.group(0))
                    i += len(m_char.group(0))
                    continue
                out.append(ch)
                i += 1
                continue
            out.append(ch)
            i += 1
            while i < n:
                c = text[i]
                out.append(c)
                if c == "\\" and i + 1 < n:
                    out.append(text[i + 1])
                    i += 2
                    continue
                i += 1
                if c == "'":
                    break
            continue

        # Backtick template/raw string literal
        if use_backtick and ch == "`":
            out.append(ch)
            i += 1
            while i < n:
                c = text[i]
                out.append(c)
                if c == "\\" and suf != ".go" and i + 1 < n:
                    out.append(text[i + 1])
                    i += 2
                    continue
                i += 1
                if c == "`":
                    break
            continue

        out.append(ch)
        i += 1
    return "".join(out)


def strip_comments_and_docstrings(text: str, suffix: str) -> str:
    """Return source code with comments and (for Python) docstrings removed."""
    if suffix.lower() == ".py":
        return _strip_python_comments_and_docstrings(text)
    return _strip_non_py_comments(text, suffix)


def count_effective_lines(text: str, suffix: str) -> tuple[int, list[str]]:
    """Count non-blank, non-comment net effective code lines and return normalized lines."""
    stripped = strip_comments_and_docstrings(text, suffix)
    effective = []
    for raw in stripped.splitlines():
        s = raw.strip()
        if not s:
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


def _polyglot_empty_func_stats(code_no_comments: str, suffix: str) -> tuple[int, int]:
    """Detect function definitions and empty `{}` stub functions in Rust, Go, Swift, C#, JS/TS, Java/Kotlin."""
    suf = suffix.lower()
    total = 0
    empty = 0
    if suf == ".rs":
        pat = re.compile(r"\b(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>]*>)?\s*\([^)]*\)\s*(?:->\s*[^{;]+)?(\{)")
    elif suf == ".go":
        pat = re.compile(r"\bfunc\s+(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*(?:\[[^\]]*\])?\s*\([^)]*\)\s*(?:[^{;\n]+)?(\{)")
    elif suf == ".swift":
        pat = re.compile(r"\bfunc\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>]*>)?\s*\([^)]*\)\s*(?:async\s+)?(?:throws\s+)?(?:->\s*[^{]+)?(\{)")
    elif suf in (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"):
        pat = re.compile(r"\b(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:<[^>]*>)?\s*\([^)]*\)\s*(?::\s*[^{]+)?(\{)")
    elif suf in (".cs", ".java", ".kt", ".kts"):
        pat = re.compile(
            r"\b(?:public|private|protected|internal)\s+(?:static\s+|async\s+|virtual\s+|override\s+|sealed\s+)*"
            r"[A-Za-z_][A-Za-z0-9_<>,\.\[\]\?\s]*\s+([A-Za-z_][A-Za-z0-9_]*)\s*\([^)]*\)\s*(\{)"
        )
    else:
        return 0, 0

    for m in pat.finditer(code_no_comments):
        name = m.group(1)
        if name in ("if", "for", "while", "switch", "catch", "lock", "using", "init", "constructor"):
            continue
        total += 1
        brace_pos = m.end() - 1
        # Check if matching '}' is immediately next with only whitespace inside
        j = brace_pos + 1
        while j < len(code_no_comments) and code_no_comments[j].isspace():
            j += 1
        if j < len(code_no_comments) and code_no_comments[j] == "}":
            empty += 1
    return total, empty


def _split_rust_inline_tests(code_no_comments: str) -> tuple[str, str]:
    """Split a Rust file into (business_code, inline_test_code) around `#[cfg(test)]` blocks."""
    m = re.search(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]", code_no_comments)
    if not m:
        return code_no_comments, ""
    return code_no_comments[:m.start()], code_no_comments[m.start():]


def _extract_declared_symbols(code_no_comments: str, suffix: str, rel_p: str) -> set[str]:
    """Extract target-level types, namespaces, Go packages, or Blazor components for cross-file wiring."""
    suf = suffix.lower()
    syms: set[str] = set()
    if suf == ".swift":
        for m in re.finditer(r"\b(?:struct|class|enum|actor|protocol)\s+([A-Z][A-Za-z0-9_]{2,})\b", code_no_comments):
            syms.add(m.group(1))
    elif suf in (".cs", ".razor", ".cshtml"):
        for m in re.finditer(r"\bnamespace\s+([A-Za-z_][A-Za-z0-9_.]*)", code_no_comments):
            for part in m.group(1).split("."):
                if len(part) >= 3:
                    syms.add(part)
        for m in re.finditer(r"\b(?:class|struct|interface|record|enum)\s+([A-Z][A-Za-z0-9_]{2,})\b", code_no_comments):
            syms.add(m.group(1))
        if suf in (".razor", ".cshtml"):
            stem = pathlib.PurePosixPath(rel_p).stem
            if len(stem) >= 3 and stem[0].isupper():
                syms.add(stem)
    elif suf == ".go":
        for m in re.finditer(r"\btype\s+([A-Z][A-Za-z0-9_]{2,})\s+(?:struct|interface)\b", code_no_comments):
            syms.add(m.group(1))
        for m in re.finditer(r"\bfunc\s+([A-Z][A-Za-z0-9_]{2,})\s*\(", code_no_comments):
            syms.add(m.group(1))
    elif suf in (".java", ".kt", ".kts"):
        for m in re.finditer(r"\b(?:class|interface|enum|object|record)\s+([A-Z][A-Za-z0-9_]{2,})\b", code_no_comments):
            syms.add(m.group(1))
    return syms


def _extract_go_package(code_no_comments: str) -> str:
    m = re.search(r"^\s*package\s+([A-Za-z_][A-Za-z0-9_]*)\b", code_no_comments, re.M)
    return m.group(1) if m else ""


def _extract_import_tokens(text: str, suffix: str) -> set[str]:
    """Extract referenced module/package/symbol tokens from comment-stripped source code."""
    tokens: set[str] = set()
    suf = suffix.lower()
    noise = {"src", "app", "lib", "pkg", "internal", "js", "ts", "tsx", "jsx", "py", "php", "rb", "cs", "rs", "go", "swift", "crate", "self", "super"}

    if suf == ".py":
        try:
            tree = ast.parse(text)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        for part in alias.name.split("."):
                            if part:
                                tokens.add(part)
                elif isinstance(node, ast.ImportFrom):
                    if node.module:
                        for part in node.module.split("."):
                            if part:
                                tokens.add(part)
                    for alias in node.names:
                        if alias.name and alias.name != "*":
                            tokens.add(alias.name)
            return tokens
        except SyntaxError:
            # Line-scoped regex fallback (never crosses newline!)
            for m in re.finditer(r"^[ \t]*(?:from[ \t]+([A-Za-z0-9_\.]+)[ \t]+import[ \t]+([A-Za-z0-9_, \t\*]+)|import[ \t]+([A-Za-z0-9_\., \t]+))", text, re.M):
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
            return tokens

    if suf in (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte"):
        for pat in (
            r"""\bfrom\s+['"]([^'"]+)['"]""",
            r"""\bimport\s+['"]([^'"]+)['"]""",
            r"""\bimport\s*\(\s*['"]([^'"]+)['"]\s*\)""",
            r"""\brequire\s*\(\s*['"]([^'"]+)['"]\s*\)""",
        ):
            for m in re.finditer(pat, text):
                for part in re.split(r"[/\\.:@]+", m.group(1).strip()):
                    if part and part not in noise:
                        tokens.add(part)
        return tokens

    if suf == ".go":
        # Grouped import ( ... ) blocks
        for block in re.finditer(r"\bimport\s*\(([^)]*)\)", text, re.S):
            for m in re.finditer(r'"([^"]+)"', block.group(1)):
                for part in re.split(r"[/\\.:@]+", m.group(1).strip()):
                    if part and part not in noise:
                        tokens.add(part)
        # Single-line import "pkg/path" or import alias "pkg/path"
        for m in re.finditer(r'\bimport\s+(?:[A-Za-z0-9_.]+\s+)?"([^"]+)"', text):
            for part in re.split(r"[/\\.:@]+", m.group(1).strip()):
                if part and part not in noise:
                    tokens.add(part)
        return tokens

    if suf == ".rs":
        for m in re.finditer(r"\bmod\s+([A-Za-z_][A-Za-z0-9_]*)\s*;", text):
            tokens.add(m.group(1))
        for m in re.finditer(r"\buse\s+([^;]+);", text, re.S):
            stmt = m.group(1)
            for ident in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", stmt):
                if ident not in noise and ident != "as":
                    tokens.add(ident)
        return tokens

    if suf in (".cs", ".razor", ".cshtml"):
        for m in re.finditer(r"(?:^|\s)@?using\s+(?:static\s+)?(?:[A-Za-z0-9_]+\s*=\s*)?([A-Za-z_][A-Za-z0-9_.]*)", text):
            for part in m.group(1).split("."):
                if part and part not in noise:
                    tokens.add(part)
        for m in re.finditer(r"@inject\s+([A-Za-z_][A-Za-z0-9_.]*)", text):
            for part in m.group(1).split("."):
                if part and part not in noise:
                    tokens.add(part)
        for m in re.finditer(r"<([A-Z][A-Za-z0-9_]{2,})\b", text):
            tokens.add(m.group(1))
        return tokens

    if suf == ".swift":
        for m in re.finditer(r"(?:@testable\s+)?\bimport\s+(?:(?:struct|class|enum|protocol|func|var|let)\s+)?([A-Za-z_][A-Za-z0-9_.]*)", text):
            for part in m.group(1).split("."):
                if part and part not in noise:
                    tokens.add(part)
        return tokens

    # Generic fallback for Java/Kotlin/C/C++/PHP/Ruby/Dart/Scala/Elixir
    for m in re.finditer(r"""(?:from|require\(|import\s+|use\s+|#include\s+)[\s\(\"'<]*([A-Za-z0-9_./:@\\-]+)""", text):
        raw_ref = m.group(1).strip()
        for part in re.split(r"[/\\.:@]+", raw_ref):
            if part and part not in noise:
                tokens.add(part)
    return tokens


def _parse_iso_ts(val) -> datetime | None:
    if not val:
        return None
    try:
        return datetime.fromisoformat(str(val).replace("Z", "+00:00"))
    except Exception:
        return None


def _lang_family(suffix: str) -> str:
    suf = suffix.lower()
    if suf in (".cs", ".razor", ".cshtml"):
        return "dotnet"
    if suf in (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte"):
        return "jsts"
    if suf in (".java", ".kt", ".kts", ".scala"):
        return "jvm"
    if suf in (".c", ".h", ".cc", ".cpp", ".hpp"):
        return "c_cpp"
    return suf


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

    # Pre-scan source files to determine if any non-solution business source tree exists
    all_source_files: list[tuple[pathlib.Path, pathlib.Path, str]] = []
    has_non_solution_biz_source = False
    for fp in sorted(repo_dir.rglob("*")):
        if not fp.is_file() or fp.is_symlink():
            continue
        rel = fp.relative_to(repo_dir)
        if _is_ignored(rel.parts):
            continue
        suf = fp.suffix.lower()
        if suf not in SOURCE_EXTS or fp.stat().st_size > 2 * 1024 * 1024:
            continue
        all_source_files.append((fp, rel, suf))
        if not is_test_or_verifier_path(rel.parts) and rel.parts[0].lower() not in SOLUTION_DIR_NAMES and not rel.name.lower().endswith((".patch", ".diff")):
            has_non_solution_biz_source = True

    business_files = []
    test_files = []
    business_loc = 0
    test_loc = 0
    nontrivial_biz_lines = []
    stub_hits = []
    py_total_funcs = 0
    py_stub_funcs = 0
    poly_total_funcs = 0
    poly_stub_funcs = 0
    biz_texts: dict[str, tuple[str, str, str]] = {}   # rel -> (suf, raw_txt, stripped_txt)
    test_texts: dict[str, tuple[str, str]] = {}       # rel -> (suf, stripped_txt)
    inline_rust_test_files: set[str] = set()

    for fp, rel, suf in all_source_files:
        txt = fp.read_text(encoding="utf-8", errors="ignore")
        stripped = strip_comments_and_docstrings(txt, suf)
        eff_lines = [ln.strip() for ln in stripped.splitlines() if ln.strip()]
        loc = len(eff_lines)
        if loc == 0:
            continue

        rel_posix = rel.as_posix()
        if is_test_or_verifier_path(rel.parts):
            test_files.append(rel_posix)
            test_loc += loc
            test_texts[rel_posix] = (suf, stripped)
            continue

        if is_patch_or_solution_overlay(rel.parts, top_dirs, has_sibling_source=has_non_solution_biz_source):
            continue

        # Handle idiomatic Rust inline `#[cfg(test)] mod tests` inside src/*.rs
        biz_stripped = stripped
        if suf == ".rs":
            b_part, t_part = _split_rust_inline_tests(stripped)
            if t_part.strip():
                t_lines = [ln.strip() for ln in t_part.splitlines() if ln.strip()]
                if t_lines:
                    inline_key = f"{rel_posix}#cfg(test)"
                    test_files.append(inline_key)
                    test_loc += len(t_lines)
                    test_texts[inline_key] = (suf, t_part)
                    inline_rust_test_files.add(inline_key)
                biz_stripped = b_part
                eff_lines = [ln.strip() for ln in biz_stripped.splitlines() if ln.strip()]
                loc = len(eff_lines)
                if loc == 0:
                    continue

        business_files.append(rel_posix)
        business_loc += loc
        biz_texts[rel_posix] = (suf, txt, biz_stripped)
        for ln in eff_lines:
            if ln not in TRIVIAL_SYNTAX_LINES and len(ln) >= 6:
                nontrivial_biz_lines.append(ln)

        # Match code stubs on comment-stripped code; match comment TODO stubs on raw text
        for lbl, pat in CODE_STUB_PATTERNS:
            if pat.search(biz_stripped):
                stub_hits.append(f"{rel_posix}:{lbl}")
        for lbl, pat in RAW_STUB_PATTERNS:
            if pat.search(txt):
                stub_hits.append(f"{rel_posix}:{lbl}")

        if suf == ".py":
            tf, sf = _python_empty_func_stats(txt)
            py_total_funcs += tf
            py_stub_funcs += sf
        else:
            tf, sf = _polyglot_empty_func_stats(biz_stripped, suf)
            poly_total_funcs += tf
            poly_stub_funcs += sf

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

    total_funcs = py_total_funcs + poly_total_funcs
    total_stub_funcs = py_stub_funcs + poly_stub_funcs
    if total_stub_funcs > 3 or (total_funcs >= 6 and (total_stub_funcs / max(1, total_funcs)) > 0.15):
        failures.append(f"excessive_empty_stub_functions: {total_stub_funcs}/{total_funcs}")

    # --- GATE 2: REAL COMPONENT INTEGRATION ---
    module_stems: dict[str, set[str]] = {}
    symbol_owners: dict[str, dict[str, set[str]]] = {}  # lang_family -> symbol -> {rel_p}
    go_pkg_files: dict[str, set[str]] = {}
    biz_namespaces: set[str] = set()

    for rel_p, (suf, _raw, biz_stripped) in biz_texts.items():
        pp = pathlib.PurePosixPath(rel_p)
        stem = pp.stem
        if stem in ("__init__", "index", "mod", "main", "lib"):
            parent_name = pp.parent.name
            if parent_name and parent_name != ".":
                module_stems.setdefault(parent_name, set()).add(rel_p)
        if len(stem) >= 3:
            module_stems.setdefault(stem, set()).add(rel_p)
        if pp.parent.name and pp.parent.name not in (".", "src", "app", "lib", "pkg", "internal") and len(pp.parent.name) >= 3:
            module_stems.setdefault(pp.parent.name, set()).add(rel_p)

        fam = _lang_family(suf)
        syms = _extract_declared_symbols(biz_stripped, suf, rel_p)
        for sym in syms:
            symbol_owners.setdefault(fam, {}).setdefault(sym, set()).add(rel_p)
            if suf in (".cs", ".razor", ".cshtml"):
                biz_namespaces.add(sym)

        if suf == ".go":
            gpkg = _extract_go_package(biz_stripped)
            if gpkg:
                go_pkg_files.setdefault(gpkg, set()).add(rel_p)

    # Guard against pure-constant zero-definition Python/imperative repos
    all_biz_py = bool(biz_texts) and all(suf == ".py" for suf, _, _ in biz_texts.values())
    if all_biz_py and py_total_funcs == 0 and business_loc >= 200:
        failures.append("business_code_no_executable_definitions: 0 functions defined in Python business code")

    internal_edges: set[tuple[str, str]] = set()
    connected_modules: set[str] = set()
    biz_signal_cats: set[str] = set()

    for rel_p, (suf, _raw, biz_stripped) in biz_texts.items():
        fam = _lang_family(suf)
        toks = _extract_import_tokens(biz_stripped, suf)
        for tok in toks:
            targets = module_stems.get(tok) or set()
            for tgt in targets:
                if tgt != rel_p:
                    internal_edges.add((rel_p, tgt))
                    connected_modules.add(rel_p)
                    connected_modules.add(tgt)

        # Target-level / same-namespace / same-package symbol cross-references (Swift, C#/Blazor, Go, Java/Kt)
        fam_syms = symbol_owners.get(fam)
        if fam_syms:
            for sym, owners in fam_syms.items():
                if rel_p in owners and len(owners) == 1:
                    continue
                if re.search(rf"\b{re.escape(sym)}\b", biz_stripped):
                    for tgt in owners:
                        if tgt != rel_p:
                            internal_edges.add((rel_p, tgt))
                            connected_modules.add(rel_p)
                            connected_modules.add(tgt)

        # Scan integration signals STRICTLY on comment-stripped business code!
        for cat, pat in INTEGRATION_SIGNALS.items():
            if pat.search(biz_stripped):
                biz_signal_cats.add(cat)

    if len(internal_edges) < min_internal_edges or len(connected_modules) < 3:
        failures.append(
            f"insufficient_cross_module_wiring: edges={len(internal_edges)} (min {min_internal_edges}), "
            f"connected_modules={len(connected_modules)} (min 3)"
        )
    if not biz_signal_cats:
        failures.append("missing_real_component_boundary_signals_in_business_code")

    # Verifier / Integration Test Check (STRICTLY on comment-stripped test code!)
    if not test_files or test_loc < min_test_loc:
        failures.append(f"verifier_or_test_loc_below_floor: files={len(test_files)}, loc={test_loc} < {min_test_loc}")

    total_asserts = 0
    total_mocks = 0
    test_imports_biz = False
    test_signal_cats: set[str] = set()
    blackbox_re = re.compile(
        r"\b(?:subprocess\.|httpx\.|requests\.|TestClient|supertest|WebApplicationFactory|"
        r"TestServer|httptest\.NewServer|artisan\s+|rails\s+|go\s+test|cargo\s+test|dotnet\s+test|swift\s+test)\b"
    )

    for rel_t, (t_suf, t_stripped) in test_texts.items():
        total_asserts += len(ASSERT_PATTERN.findall(t_stripped))
        total_mocks += len(MOCK_PATTERN.findall(t_stripped))
        if rel_t in inline_rust_test_files:
            test_imports_biz = True
        t_toks = _extract_import_tokens(t_stripped, t_suf)
        if any(tok in module_stems or tok in biz_namespaces for tok in t_toks):
            test_imports_biz = True
        # Same-package Go `_test.go`
        if t_suf == ".go":
            t_pkg = _extract_go_package(t_stripped)
            if t_pkg and (t_pkg in go_pkg_files or t_pkg.removesuffix("_test") in go_pkg_files):
                test_imports_biz = True
        # Swift `@testable import` or target-level symbol reference in tests (Swift, C#, Go, Java/Kt)
        if t_suf == ".swift" and re.search(r"@testable\s+import\s+[A-Za-z_][A-Za-z0-9_]*", t_stripped):
            test_imports_biz = True
        fam_syms = symbol_owners.get(_lang_family(t_suf))
        if not test_imports_biz and fam_syms:
            for sym in fam_syms:
                if re.search(rf"\b{re.escape(sym)}\b", t_stripped):
                    test_imports_biz = True
                    break
        # Subprocess / HTTP / CLI black-box verifiers also count as exercising business code
        if blackbox_re.search(t_stripped):
            test_imports_biz = True
        for cat, pat in INTEGRATION_SIGNALS.items():
            if pat.search(t_stripped):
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
        "tree_sha_changed_from_baseline": False,
        "chronology_valid": False,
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
                    if not cmd_s or is_fake_trial_cmd(cmd_s):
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
                    pass_sha = latest_pass.get("source_tree_sha256")
                    matched = (pass_sha == current_tree_sha)
                    trace_summary["tree_sha_matched"] = matched
                    trace_summary["latest_pass_tree_sha256"] = pass_sha
                    trace_summary["latest_pass_cmd"] = latest_pass.get("cmd")
                    if not matched:
                        failures.append(
                            "trial_trace_stale_tree_mismatch: repository files changed after last passing trial run; re-run record_trial.py --stage verify_pass"
                        )
                    if neg_runs:
                        pass_ts = _parse_iso_ts(latest_pass.get("ts_end_utc") or latest_pass.get("ts_start_utc"))
                        sha_changed = any(r.get("source_tree_sha256") != pass_sha for r in neg_runs)
                        trace_summary["tree_sha_changed_from_baseline"] = sha_changed
                        if not sha_changed:
                            failures.append(
                                "trial_trace_same_tree_sha_for_fail_and_pass: baseline_fail and verify_pass share identical source_tree_sha256"
                            )
                        chrono_ok = False
                        if pass_ts is not None:
                            for r in neg_runs:
                                neg_ts = _parse_iso_ts(r.get("ts_end_utc") or r.get("ts_start_utc"))
                                if neg_ts is not None and neg_ts < pass_ts and r.get("source_tree_sha256") != pass_sha:
                                    chrono_ok = True
                                    break
                        trace_summary["chronology_valid"] = chrono_ok
                        if not chrono_ok:
                            failures.append(
                                "trial_trace_invalid_chronology_neg_after_pass: baseline_fail must precede verify_pass (neg_ts < pass_ts)"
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
            "stub_functions": f"{total_stub_funcs}/{total_funcs}",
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
