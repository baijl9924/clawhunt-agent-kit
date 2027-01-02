#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Deterministic high-bar delivery hard gates for ClawHunt Harbor/B4/B5/B6 packages.

Pure Python stdlib (zero third-party dependencies) so it runs identically both on the host
(`scripts/judge_audit.py`) and inside isolated Muse sandboxes (`sandbox-scripts/muse_deliver.py`).

Enforces:
  1. Score Floor: minimum official `critic.score` & `judge_score` >= 9 (config-driven).
  2. Starter Business Source Code Floor: rejects thin/toy starter codebases by counting
     non-empty, non-comment, anti-padding business SLOC, file count, bytes, and substantive
     domain modules (strictly excluding tests, patches, fixtures, audit/verifier helpers).
  3. Real Component Integration: requires real multi-service Docker Compose topology with
     backing infra/components (Postgres/Redis/NATS/Kafka/RabbitMQ/etc. or real multi-service
     build) + genuine client/SQL/protocol wiring in starter business code (B4/B5), or real
     multi-service / compiled systems toolchain integration (B6). Bans reference-only or
     unexecuted placeholder compose files.
  4. Real Trial & Telemetry Trajectory: requires non-zero real token telemetry, non-zero
     elapsed/wait timing, non-synthetic timestamp cadence, explicit model identity, >= 4
     structured trajectory steps, and rejects scripted/simulated/unmetered fake trials.
"""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime
import json
import os
from pathlib import Path
import re
import sys
from typing import Any

DEFAULT_DELIVERY_GATES: dict[str, Any] = {
    "minCriticScore": 9,
    "starterSourceFloor": {
        "B4": {"minFiles": 10, "minSubstantiveModules": 5, "minSloc": 1200, "minBytes": 35000},
        "B5": {"minFiles": 10, "minSubstantiveModules": 5, "minSloc": 1000, "minBytes": 28000},
        "B6": {"minFiles": 8, "minSubstantiveModules": 4, "minSloc": 800, "minBytes": 24000},
    },
    "substantiveModuleMinSloc": 40,
    "maxIdenticalLineRepeats": 8,
    "requireRealComponentIntegration": True,
    "requireRealTrialTrajectory": True,
    "minTrialTurns": 4,
    "minTrialLogBytes": 400,
    "minTrialReportBytes": 300,
    "minTraceInputTokens": 100,
    "minTraceOutputTokens": 50,
}

CODE_EXTS: set[str] = {
    ".py", ".go", ".ts", ".tsx", ".js", ".jsx", ".vue", ".svelte",
    ".rs", ".java", ".kt", ".c", ".h", ".cpp", ".hpp", ".cc", ".cs",
    ".razor", ".cshtml", ".html", ".css",
    ".rb", ".php", ".sql", ".proto", ".graphql", ".dart", ".scala", ".swift", ".zig",
}

EXCLUDED_DIRS: set[str] = {
    ".git", ".hg", ".svn", ".venv", "venv", "env", "node_modules", "__pycache__",
    "vendor", "dist", "build", ".build", "bin", "obj", "target", ".next", ".nuxt",
    ".pytest_cache", ".mypy_cache", ".swiftpm",
    "tests", "test", "__tests__", "spec", "specs", "e2e",
    "solution", "solutions", "patches", "oracle",
    "audit", "verification", "verify", "verifier", "checks", "reports",
    "eval_logs", "qa_artifacts", "milestones", "checkpoints",
    "docs", "doc", "examples", "example", "fixtures", "fixture", "seeds", "seed",
    "trial", "trials", "runs", "logs", "harbor_kit", "harness",
}

HASH_COMMENT_EXTS: frozenset[str] = frozenset(
    {".py", ".sh", ".bash", ".zsh", ".rb", ".yml", ".yaml", ".toml", ".r", ".pl", ".ps1", ".graphql"}
)
SQL_COMMENT_EXTS: frozenset[str] = frozenset({".sql"})
HTML_COMMENT_EXTS: frozenset[str] = frozenset({".html", ".htm", ".xml", ".razor", ".cshtml", ".vue", ".svelte"})
SLASH_COMMENT_EXTS: frozenset[str] = frozenset(
    {
        ".go", ".ts", ".tsx", ".js", ".jsx", ".rs", ".java", ".kt", ".c", ".h",
        ".cpp", ".hpp", ".cc", ".cs", ".php", ".proto", ".dart", ".scala",
        ".swift", ".zig", ".css", ".vue", ".svelte", ".razor", ".cshtml",
    }
)

EXCLUDED_FILENAME_RE = re.compile(
    r"^(?:"
    r"test_.*|.*_test\.[a-z0-9]+|.*\.(?:test|spec)\.[a-z0-9]+|conftest\.py|"
    r"verify(?:_.*)?\.py|run_all\.py|run_verify\.py|check_.*\.py|mutate.*\.py|mutation.*\.py|"
    r"trial.*\.py|model_trial.*\.py|make_manifest\.py|apply_patch\.py|harness\.py|"
    r"setup\.py|manage_audit\.py|fixtures?\.py|seed(?:_.*)?\.py|mock_data\.py|sample_data\.py"
    r")$",
    re.I,
)

COMMENT_PREFIXES = ("#", "//", "/*", "*", "--", "<!--")

COMPOSE_FILENAMES = ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml")

FAKE_COMPOSE_RE = re.compile(
    r"\b(?:reference\s+only|not\s+executed|placeholder\s+compose|dummy\s+service|"
    r"mock\s+only|no\s+docker\s+daemon|not\s+actually\s+run|for\s+illustration\s+only)\b",
    re.I,
)
FAKE_SLEEP_CMD_RE = re.compile(r"\b(?:sleep\s+infinity|tail\s+-f\s+/dev/null)\b", re.I)

BACKING_IMAGE_SIGNATURES: dict[str, tuple[str, ...]] = {
    "postgres": ("postgres", "postgis", "timescaledb", "pgvector", "cockroach"),
    "mysql": ("mysql", "mariadb", "percona"),
    "redis": ("redis", "valkey", "dragonfly", "keydb"),
    "nats": ("nats",),
    "rabbitmq": ("rabbitmq",),
    "kafka": ("kafka", "redpanda", "confluentinc/cp-kafka"),
    "clickhouse": ("clickhouse",),
    "mongo": ("mongo",),
    "minio": ("minio", "localstack"),
    "search": ("opensearch", "elasticsearch", "meilisearch", "typesense", "qdrant"),
    "proxy": ("nginx", "envoy", "caddy", "haproxy", "traefik"),
    "memcached": ("memcached",),
    "etcd": ("etcd", "consul", "zookeeper"),
    "mqtt": ("mosquitto", "emqx"),
    "observability": ("prometheus", "jaeger", "otel", "grafana", "loki"),
}

COMPONENT_WIRING_PATTERNS: dict[str, re.Pattern[str]] = {
    "postgres": re.compile(
        r"\b(?:pg8000|psycopg|asyncpg|pgx|lib/pq|sqlalchemy|sqlx|diesel|prisma|drizzle|"
        r"knex|typeorm|sequelize|npgsql|tokio_postgres|deadpool_postgres|EntityFrameworkCore|"
        r"DATABASE_URL|PGHOST|PGDATABASE|CREATE\s+TABLE|SELECT\s+.+\s+FROM|"
        r"INSERT\s+INTO|BEGIN\s+TRANSACTION|pg_advisory_lock)\b",
        re.I,
    ),
    "mysql": re.compile(
        r"\b(?:pymysql|aiomysql|mysql2|go-sql-driver/mysql|MySqlConnector|MYSQL_HOST|MYSQL_DATABASE|CREATE\s+TABLE)\b",
        re.I,
    ),
    "redis": re.compile(
        r"(?:\b(?:import\s+redis|from\s+redis|valkey|ioredis|go-redis|StackExchange\.Redis|redis_rs|"
        r"REDIS_URL|REDIS_HOST|XADD|XREADGROUP|HSET|SETNX|ZADD)\b|"
        r"(?:redis://|(?::|port\s*[:=]\s*)6379\b))",
        re.I,
    ),
    "nats": re.compile(r"(?:\b(?:nats\.connect|nats-py|nats\.go|async-nats|NATS_URL|jetstream)\b|nats://|(?::|port\s*[:=]\s*)4222\b)", re.I),
    "rabbitmq": re.compile(r"(?:\b(?:pika|aio_pika|amqp|amqplib|AMQP_URL|RABBITMQ_URL|RABBITMQ_HOST)\b|amqps?://|(?::|port\s*[:=]\s*)5672\b)", re.I),
    "kafka": re.compile(r"(?:\b(?:kafka|aiokafka|confluent_kafka|kafkajs|sarama|franz-go|rdkafka|KAFKA_BOOTSTRAP|KAFKA_BROKERS)\b|(?::|port\s*[:=]\s*)9092\b)", re.I),
    "clickhouse": re.compile(r"(?:\b(?:clickhouse|clickhouse_connect|clickhouse_driver|CLICKHOUSE_HOST|CLICKHOUSE_URL)\b|clickhouse://|(?::|port\s*[:=]\s*)8123\b)", re.I),
    "mongo": re.compile(r"(?:\b(?:pymongo|motor|mongoose|mongodb|MONGO_URI|MONGODB_URI)\b|mongodb(?:\+srv)?://|(?::|port\s*[:=]\s*)27017\b)", re.I),
    "minio": re.compile(r"(?:\b(?:minio|boto3|botocore|@aws-sdk/client-s3|aws-sdk/client-s3|minio-go|MINIO_ENDPOINT|MINIO_ACCESS_KEY|S3_ENDPOINT|S3_BUCKET|AWS_S3)\b|s3://|minio:9000\b)", re.I),
    "search": re.compile(r"(?:\b(?:opensearch|elasticsearch|meilisearch|typesense|qdrant|ELASTICSEARCH_URL|OPENSEARCH_URL|QDRANT_URL)\b|(?::|port\s*[:=]\s*)(?:9200|6333)\b)", re.I),
    "proxy": re.compile(r"\b(?:proxy_pass|upstream|reverse_proxy|X-Forwarded-(?:For|Proto|Host)|nginx|envoy|caddy)\b", re.I),
    "memcached": re.compile(r"(?:\b(?:pymemcache|memcache|memcached|MEMCACHED_HOST)\b|(?::|port\s*[:=]\s*)11211\b)", re.I),
    "etcd": re.compile(r"(?:\b(?:etcd3|clientv3|consul|ETCD_ENDPOINTS|CONSUL_HTTP_ADDR)\b|(?::|port\s*[:=]\s*)(?:2379|8500)\b)", re.I),
    "mqtt": re.compile(r"(?:\b(?:paho|mqtt|mosquitto|MQTT_BROKER|MQTT_URL)\b|mqtts?://|(?::|port\s*[:=]\s*)1883\b)", re.I),
    "observability": re.compile(r"(?:\b(?:opentelemetry|prometheus_client|prom-client|otlp|OTEL_EXPORTER)\b|(?::|port\s*[:=]\s*)(?:4317|4318|9090)\b)", re.I),
}

COMPILED_TOOLCHAIN_RE = re.compile(
    r"\b(?:gcc|g\+\+|clang|clang\+\+|cmake|make|meson|ninja|cargo\s+build|rustc|"
    r"go\s+build|zig\s+build|javac|mvn|gradle|dotnet\s+build|gfortran|nasm|cython|maturin|pybind11)\b",
    re.I,
)

FAKE_TRIAL_CONFESSION_RE = re.compile(
    r"(?:"
    r"scripted\s+(?:partial\s+)?fix|scripted\s+attempt|scripted\s+trial|scripted\s+solver|"
    r"simulated\s+(?:model\s+)?trial|mock\s+(?:model\s+)?trial|placeholder\s+(?:model\s+)?trial|"
    r"synthetic\s+(?:model\s+)?trial|synthetic\s+trace|dummy\s+tokens?|fake\s+tokens?|"
    r"token\s+counts?\s+not\s+metered|not\s+metered\s+in\s+(?:authoring|sandbox)|"
    r"unmetered\s+tokens?|without\s+invoking\s+(?:a|any)\s+(?:real\s+)?(?:model|llm)|"
    r"not\s+actually\s+run|fabricated\s+(?:trial|trace|tokens?)|"
    r"\"(?:model|agent|solver_mode)\"\s*:\s*\"(?:scripted|mock|dummy|simulated|placeholder|fake)\""
    r")",
    re.I,
)


def load_delivery_gates_config(config_path: str | Path | None = None) -> dict[str, Any]:
    """Load deliveryGates overrides from guardrails.json (relative to repo or env)."""
    cfg = json.loads(json.dumps(DEFAULT_DELIVERY_GATES))
    candidates = []
    if config_path:
        candidates.append(Path(config_path))
    if os.environ.get("GUARDRAILS_CONFIG"):
        candidates.append(Path(os.environ["GUARDRAILS_CONFIG"]))
    here = Path(__file__).resolve().parent
    candidates.extend([
        here.parent / "config" / "guardrails.json",
    ])
    for cand in candidates:
        if cand.is_file():
            try:
                raw = json.loads(cand.read_text(encoding="utf-8"))
                dg = raw.get("deliveryGates")
                if isinstance(dg, dict):
                    for k, v in dg.items():
                        if k == "starterSourceFloor" and isinstance(v, dict):
                            for cat, rules in v.items():
                                if isinstance(rules, dict):
                                    cfg["starterSourceFloor"].setdefault(cat, {}).update(rules)
                        else:
                            cfg[k] = v
                break
            except Exception:
                pass
    if os.environ.get("CLAWHUNT_MIN_CRITIC_SCORE"):
        try:
            cfg["minCriticScore"] = float(os.environ["CLAWHUNT_MIN_CRITIC_SCORE"])
        except Exception:
            pass
    return cfg


def get_min_critic_score(config_path: str | Path | None = None) -> float:
    return float(load_delivery_gates_config(config_path).get("minCriticScore", 9))


def _strip_comment_lines_for_scan(text: str, ext: str = ".py") -> str:
    """Strip full-line comments and block comments before matching wiring signals."""
    ext_l = (ext or "").lower()
    is_hash = ext_l in HASH_COMMENT_EXTS or ext_l == ".php"
    is_slash = ext_l in SLASH_COMMENT_EXTS
    is_sql = ext_l in SQL_COMMENT_EXTS
    is_html = ext_l in HTML_COMMENT_EXTS
    is_razor = ext_l in {".razor", ".cshtml"}

    out_lines: list[str] = []
    in_block_delim: str | None = None
    for raw_ln in text.splitlines():
        s = raw_ln.strip()
        if not s:
            continue
        if in_block_delim is not None:
            if in_block_delim in s:
                in_block_delim = None
            continue
        if is_slash and s.startswith("/*"):
            if "*/" not in s:
                in_block_delim = "*/"
            continue
        if is_html and s.startswith("<!--"):
            if "-->" not in s:
                in_block_delim = "-->"
            continue
        if is_razor and s.startswith("@*"):
            if "*@" not in s:
                in_block_delim = "*@"
            continue
        if is_hash and s.startswith("#"):
            continue
        if is_slash and s.startswith("//"):
            continue
        if is_sql and s.startswith("--"):
            continue
        out_lines.append(raw_ln)
    return "\n".join(out_lines)


def _count_logical_lines(text: str, line_counter: Counter[str], max_repeats: int, ext: str = ".py") -> int:
    ext_l = (ext or ".py").lower()
    is_hash = ext_l in HASH_COMMENT_EXTS or ext_l == ".php"
    is_slash = ext_l in SLASH_COMMENT_EXTS
    is_sql = ext_l in SQL_COMMENT_EXTS
    is_html = ext_l in HTML_COMMENT_EXTS
    is_razor = ext_l in {".razor", ".cshtml"}
    is_py = ext_l == ".py"

    sloc = 0
    in_block_delim: str | None = None
    for raw_ln in text.splitlines():
        s = raw_ln.strip()
        if not s:
            continue
        if in_block_delim is not None:
            if in_block_delim in s:
                in_block_delim = None
            continue
        if is_slash and s.startswith("/*"):
            if "*/" not in s:
                in_block_delim = "*/"
            continue
        if is_html and s.startswith("<!--"):
            if "-->" not in s:
                in_block_delim = "-->"
            continue
        if is_razor and s.startswith("@*"):
            if "*@" not in s:
                in_block_delim = "*@"
            continue
        if is_py and s.startswith('"""'):
            if s.count('"""') == 1:
                in_block_delim = '"""'
            continue
        if is_py and s.startswith("'''"):
            if s.count("'''") == 1:
                in_block_delim = "'''"
            continue
        if is_hash and s.startswith("#"):
            continue
        if is_slash and s.startswith("//"):
            continue
        if is_sql and s.startswith("--"):
            continue
        # Skip pure closing brackets/braces that add no logic
        if s in ("{", "}", "[", "]", "(", ")", ");", "},", "],", "pass", "..."):
            continue
        norm = re.sub(r"\s+", " ", s)
        if line_counter[norm] >= max_repeats:
            continue
        line_counter[norm] += 1
        sloc += 1
    return sloc


def _is_business_source_file(rel_path: Path) -> bool:
    parts_low = [p.lower() for p in rel_path.parts]
    if any(p in EXCLUDED_DIRS for p in parts_low[:-1]):
        return False
    name = rel_path.name
    if rel_path.suffix.lower() not in CODE_EXTS:
        return False
    if EXCLUDED_FILENAME_RE.match(name):
        return False
    # Root-level single helper scripts are usually verifiers/tools unless there is no subdirectory code
    if len(rel_path.parts) == 1 and name.lower() in ("verify.py", "run.py", "audit.py", "eval.py", "grade.py"):
        return False
    return True


def verify_starter_source_floor(
    repo_dir: Path,
    category: str,
    cfg: dict[str, Any] | None = None,
) -> tuple[list[str], dict[str, Any]]:
    """Enforce starter business source code depth (files, substantive modules, SLOC, bytes)."""
    cfg = cfg or load_delivery_gates_config()
    cat = category.upper() if category else "B4"
    floors = (cfg.get("starterSourceFloor") or {}).get(cat) or DEFAULT_DELIVERY_GATES["starterSourceFloor"]["B4"]
    min_files = int(floors.get("minFiles", 10))
    min_mods = int(floors.get("minSubstantiveModules", 5))
    min_sloc = int(floors.get("minSloc", 1200))
    min_bytes = int(floors.get("minBytes", 35000))
    mod_min_sloc = int(cfg.get("substantiveModuleMinSloc", 40))
    max_repeats = int(cfg.get("maxIdenticalLineRepeats", 8))

    line_counter: Counter[str] = Counter()
    counted_files = []
    total_sloc = 0
    total_bytes = 0
    substantive_modules = 0

    for fp in sorted(repo_dir.rglob("*")):
        if not fp.is_file():
            continue
        rel = fp.relative_to(repo_dir)
        if not _is_business_source_file(rel):
            continue
        sz = fp.stat().st_size
        if sz > 1_500_000:
            # Skip vendored giant bundles/minified assets from inflating code size
            continue
        txt = fp.read_text(encoding="utf-8", errors="ignore")
        sloc = _count_logical_lines(txt, line_counter, max_repeats, ext=fp.suffix.lower())
        total_sloc += sloc
        total_bytes += sz
        if sloc >= mod_min_sloc:
            substantive_modules += 1
        counted_files.append({"path": rel.as_posix(), "sloc": sloc, "bytes": sz})

    errs: list[str] = []
    if len(counted_files) < min_files:
        errs.append(f"starter_source_floor ({cat}): business source files={len(counted_files)} < {min_files}")
    if substantive_modules < min_mods:
        errs.append(
            f"starter_source_floor ({cat}): substantive modules (>={mod_min_sloc} SLOC)={substantive_modules} < {min_mods}"
        )
    if total_sloc < min_sloc:
        errs.append(f"starter_source_floor ({cat}): unique business SLOC={total_sloc} < {min_sloc}")
    if total_bytes < min_bytes:
        errs.append(f"starter_source_floor ({cat}): business source bytes={total_bytes} < {min_bytes}")

    info = {
        "executed": True,
        "status": "PASS" if not errs else "FAIL",
        "category": cat,
        "files": len(counted_files),
        "substantive_modules": substantive_modules,
        "sloc": total_sloc,
        "bytes": total_bytes,
        "thresholds": {
            "min_files": min_files,
            "min_substantive_modules": min_mods,
            "min_sloc": min_sloc,
            "min_bytes": min_bytes,
        },
        "top_files": sorted(counted_files, key=lambda x: -x["sloc"])[:10],
    }
    return errs, info


def parse_compose_services(compose_text: str) -> dict[str, dict[str, Any]]:
    """Lightweight stdlib parser extracting top-level `services:` definitions from docker-compose YAML."""
    services: dict[str, dict[str, Any]] = {}
    in_services = False
    services_indent = -1
    cur_svc: str | None = None
    svc_indent = -1

    for raw_ln in compose_text.splitlines():
        if not raw_ln.strip() or raw_ln.lstrip().startswith("#"):
            continue
        indent = len(raw_ln) - len(raw_ln.lstrip(" "))
        stripped = raw_ln.strip()

        if not in_services:
            if stripped == "services:" or stripped.startswith("services: "):
                in_services = True
                services_indent = indent
            continue

        if indent <= services_indent:
            # Left top-level services block (e.g., networks:, volumes:)
            break

        if cur_svc is None or indent <= svc_indent:
            m = re.match(r"^([A-Za-z0-9_.-]+)\s*:\s*(?:#.*)?$", stripped)
            if m:
                cur_svc = m.group(1)
                svc_indent = indent
                services[cur_svc] = {"image": "", "has_build": False, "command": "", "raw_lines": []}
            continue

        if cur_svc is not None:
            services[cur_svc]["raw_lines"].append(stripped)
            if stripped.startswith("image:"):
                img = stripped.split(":", 1)[1].strip().strip("\"'")
                services[cur_svc]["image"] = img
            elif stripped.startswith("build:"):
                services[cur_svc]["has_build"] = True
            elif stripped.startswith("command:"):
                services[cur_svc]["command"] = stripped.split(":", 1)[1].strip()

    return services


def _detect_backing_kind(image: str) -> str | None:
    low = image.lower()
    for kind, tokens in BACKING_IMAGE_SIGNATURES.items():
        if any(tok in low for tok in tokens):
            return kind
    return None


def verify_real_component_integration(
    repo_dir: Path,
    category: str,
    cfg: dict[str, Any] | None = None,
) -> tuple[list[str], dict[str, Any]]:
    """Verify genuine multi-component/runtime integration (not pure-stdlib toy or mock-only compose)."""
    cfg = cfg or load_delivery_gates_config()
    if not cfg.get("requireRealComponentIntegration", True):
        return [], {"executed": False, "status": "SKIPPED"}

    cat = category.upper() if category else "B4"
    errs: list[str] = []

    compose_path = next((repo_dir / n for n in COMPOSE_FILENAMES if (repo_dir / n).is_file()), None)
    dockerfile_path = next(
        (repo_dir / n for n in ("Dockerfile", "environment/Dockerfile") if (repo_dir / n).is_file()),
        None,
    )

    services: dict[str, dict[str, Any]] = {}
    backing_components: list[dict[str, str]] = []
    build_services: list[str] = []

    if compose_path is not None:
        ctext = compose_path.read_text(encoding="utf-8", errors="ignore")
        if FAKE_COMPOSE_RE.search(ctext):
            errs.append(
                f"real_component_integration: {compose_path.name} contains placeholder/unexecuted marker "
                "(e.g. 'reference only' / 'not executed'); must be a real runnable compose stack"
            )
        services = parse_compose_services(ctext)
        for sname, smeta in services.items():
            img = smeta.get("image") or ""
            raw_joined = "\n".join(smeta.get("raw_lines") or [])
            kind = _detect_backing_kind(img)
            if kind:
                if FAKE_SLEEP_CMD_RE.search(raw_joined):
                    errs.append(f"real_component_integration: backing service '{sname}' uses fake sleep/tail command")
                backing_components.append({"service": sname, "image": img, "kind": kind})
            elif smeta.get("has_build"):
                build_services.append(sname)

    # Collect business source text for wiring verification
    src_corpus_chunks = []
    total_corpus = 0
    for fp in sorted(repo_dir.rglob("*")):
        if not fp.is_file():
            continue
        rel = fp.relative_to(repo_dir)
        if not _is_business_source_file(rel):
            continue
        if fp.stat().st_size > 500_000:
            continue
        txt = _strip_comment_lines_for_scan(
            fp.read_text(encoding="utf-8", errors="ignore"), ext=fp.suffix.lower()
        )
        src_corpus_chunks.append(txt)
        total_corpus += len(txt)
        if total_corpus >= 600_000:
            break
    # Also include config/nginx/sql files if present under starter dirs
    for ext in ("*.sql", "*.conf", "*.toml", "*.json"):
        for fp in sorted(repo_dir.rglob(ext)):
            if not fp.is_file() or any(p.lower() in EXCLUDED_DIRS for p in fp.relative_to(repo_dir).parts[:-1]):
                continue
            if fp.stat().st_size <= 200_000:
                cfg_ext = ".sh" if fp.suffix.lower() == ".conf" else fp.suffix.lower()
                src_corpus_chunks.append(
                    _strip_comment_lines_for_scan(fp.read_text(encoding="utf-8", errors="ignore"), ext=cfg_ext)
                )
    src_corpus = "\n".join(src_corpus_chunks)

    wired_kinds: list[str] = []
    unwired_kinds: list[str] = []
    for bc in backing_components:
        pat = COMPONENT_WIRING_PATTERNS.get(bc["kind"])
        if pat and pat.search(src_corpus):
            wired_kinds.append(f"{bc['service']}:{bc['kind']}")
        else:
            unwired_kinds.append(f"{bc['service']}:{bc['kind']}")

    has_multi_build = len(build_services) >= 2
    has_real_multi_service = len(services) >= 2 and (len(wired_kinds) >= 1 or has_multi_build)

    # Check B6 native/compiled toolchain alternative
    df_text = dockerfile_path.read_text(encoding="utf-8", errors="ignore") if dockerfile_path else ""
    compiled_hits = sorted(set(m.group(0).lower() for m in COMPILED_TOOLCHAIN_RE.finditer(df_text)))
    # Also check Makefile/Cargo.toml/go.mod/CMakeLists.txt for B6 compiled systems tasks
    native_manifests = [
        n for n in ("Cargo.toml", "go.mod", "CMakeLists.txt", "Makefile", "meson.build", "pom.xml", "build.gradle")
        if any(
            fp.name == n and not any(p.lower() in EXCLUDED_DIRS for p in fp.relative_to(repo_dir).parts[:-1])
            for fp in repo_dir.rglob(n)
        )
    ]
    has_compiled_system = bool(compiled_hits and native_manifests)

    if cat in ("B4", "B5"):
        if compose_path is None:
            errs.append(f"real_component_integration ({cat}): missing docker-compose.yml with >= 2 integrated services")
        elif len(services) < 2:
            errs.append(
                f"real_component_integration ({cat}): {compose_path.name} defines only {len(services)} service(s); "
                "require >= 2 services (app + real backing component like Postgres/Redis/NATS/worker/frontend)"
            )
        elif not has_real_multi_service:
            if backing_components and unwired_kinds:
                errs.append(
                    f"real_component_integration ({cat}): compose declares backing component(s) {unwired_kinds} "
                    "but starter business source has no real client/SQL/protocol wiring to them"
                )
            else:
                errs.append(
                    f"real_component_integration ({cat}): compose services {list(services.keys())} lack a recognized "
                    "real backing infrastructure component (Postgres/Redis/NATS/Kafka/RabbitMQ/etc.) or multi-service build"
                )
    elif cat == "B6":
        if not (has_real_multi_service or has_compiled_system):
            errs.append(
                "real_component_integration (B6): require either a real multi-service docker-compose stack "
                "(>= 2 wired services) OR a real compiled systems/engine toolchain build in Dockerfile "
                "(e.g. gcc/clang/cargo/go build + Makefile/Cargo.toml/go.mod/CMakeLists.txt)"
            )

    info = {
        "executed": True,
        "status": "PASS" if not errs else "FAIL",
        "category": cat,
        "compose_file": compose_path.name if compose_path else None,
        "service_count": len(services),
        "services": list(services.keys()),
        "backing_components": backing_components,
        "wired_components": wired_kinds,
        "build_services": build_services,
        "compiled_toolchain_hits": compiled_hits,
        "native_manifests": native_manifests,
    }
    return errs, info


def _parse_ts_epoch(val: Any) -> float | None:
    if isinstance(val, bool):
        return None
    if isinstance(val, (int, float)) and val > 0:
        return float(val)
    if isinstance(val, str) and val.strip():
        s = val.strip()
        iso = s[:-1] + "+00:00" if s.endswith("Z") else s
        try:
            return datetime.fromisoformat(iso).timestamp()
        except Exception:
            return None
    return None


def _extract_tokens_and_duration(obj: dict[str, Any]) -> tuple[int, int, float, str]:
    """Recursively extract (input_tokens, output_tokens, duration_ms, model_id) from a dict."""
    in_tok = 0
    out_tok = 0
    dur_ms = 0.0
    model_id = ""

    for k in ("input_tokens", "prompt_tokens", "total_input_tokens", "tokens_in"):
        v = obj.get(k)
        if isinstance(v, (int, float)) and not isinstance(v, bool) and v > 0:
            in_tok = max(in_tok, int(v))
    for k in ("output_tokens", "completion_tokens", "total_output_tokens", "tokens_out"):
        v = obj.get(k)
        if isinstance(v, (int, float)) and not isinstance(v, bool) and v > 0:
            out_tok = max(out_tok, int(v))
    for nested_k in ("usage", "summary", "totals"):
        nested = obj.get(nested_k)
        if isinstance(nested, dict):
            ui, uo, ud, um = _extract_tokens_and_duration(nested)
            in_tok = max(in_tok, ui)
            out_tok = max(out_tok, uo)
            dur_ms = max(dur_ms, ud)
            if not model_id and um:
                model_id = um

    for k in ("wait_ms", "duration_ms", "elapsed_ms", "latency_ms", "total_wait_ms"):
        v = obj.get(k)
        if isinstance(v, (int, float)) and not isinstance(v, bool) and v > 0:
            dur_ms = max(dur_ms, float(v))
    for k in ("elapsed_sec", "elapsed_seconds", "duration_sec", "duration_seconds", "wall_time_sec", "trial_wall_time_sec"):
        v = obj.get(k)
        if isinstance(v, (int, float)) and not isinstance(v, bool) and v > 0:
            dur_ms = max(dur_ms, float(v) * 1000.0)

    for k in ("model", "model_name", "model_id", "solver_model", "agent_model", "llm_model"):
        v = obj.get(k)
        if isinstance(v, str) and v.strip():
            model_id = v.strip()
            break

    return in_tok, out_tok, dur_ms, model_id


def verify_real_trial_trajectory(
    repo_dir: Path,
    category: str,
    cfg: dict[str, Any] | None = None,
) -> tuple[list[str], dict[str, Any]]:
    """Enforce authentic model trial logs, real token telemetry, and reject scripted/fake trials."""
    cfg = cfg or load_delivery_gates_config()
    if not cfg.get("requireRealTrialTrajectory", True):
        return [], {"executed": False, "status": "SKIPPED"}

    cat = category.upper() if category else "B4"
    min_turns = int(cfg.get("minTrialTurns", 4))
    min_log_bytes = int(cfg.get("minTrialLogBytes", 400))
    min_rep_bytes = int(cfg.get("minTrialReportBytes", 300))
    min_trace_in = int(cfg.get("minTraceInputTokens", 100))
    min_trace_out = int(cfg.get("minTraceOutputTokens", 50))

    errs: list[str] = []

    # 1. Scan all trial/trace files for fake/scripted confessions
    all_trial_candidates = [
        fp for fp in sorted(repo_dir.rglob("*"))
        if fp.is_file()
        and not any(p in (".git", "node_modules", "__pycache__", ".venv", "venv") for p in fp.parts)
        and (
            "trial" in fp.name.lower()
            or "trace.jsonl" == fp.name.lower()
            or ("runs" in [p.lower() for p in fp.relative_to(repo_dir).parts] and fp.suffix.lower() in (".jsonl", ".json", ".md"))
        )
    ]

    confession_hits = []
    for fp in all_trial_candidates:
        if fp.stat().st_size > 2_000_000:
            continue
        txt = fp.read_text(encoding="utf-8", errors="ignore")
        m = FAKE_TRIAL_CONFESSION_RE.search(txt)
        if m:
            confession_hits.append(f"{fp.relative_to(repo_dir).as_posix()}: matched '{m.group(0)}'")
    if confession_hits:
        errs.append(f"real_trial_trajectory: fake/scripted/unmetered trial detected: {confession_hits[:3]}")

    # 2. Validate milestones/trace.jsonl real telemetry (mandatory for B4, checked whenever present)
    trace_path = repo_dir / "milestones" / "trace.jsonl"
    trace_stats: dict[str, Any] = {"present": trace_path.is_file()}
    if trace_path.is_file():
        t_in = 0
        t_out = 0
        t_wait = 0.0
        ev_count = 0
        zero_tok_lines = 0
        ts_epochs: list[float] = []
        for raw_ln in trace_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            s = raw_ln.strip()
            if not s:
                continue
            try:
                obj = json.loads(s)
            except Exception:
                continue
            if not isinstance(obj, dict):
                continue
            ev_count += 1
            in_t = obj.get("input_tokens")
            out_t = obj.get("output_tokens")
            w_ms = obj.get("wait_ms")
            if isinstance(in_t, int) and not isinstance(in_t, bool) and in_t > 0:
                t_in += in_t
            if isinstance(out_t, int) and not isinstance(out_t, bool) and out_t > 0:
                t_out += out_t
            if not (isinstance(in_t, int) and in_t > 0 and isinstance(out_t, int) and out_t > 0):
                zero_tok_lines += 1
            if isinstance(w_ms, (int, float)) and not isinstance(w_ms, bool) and w_ms > 0:
                t_wait += float(w_ms)
            ep = _parse_ts_epoch(obj.get("timestamp"))
            if ep is not None:
                ts_epochs.append(ep)

        trace_stats.update({
            "events": ev_count,
            "total_input_tokens": t_in,
            "total_output_tokens": t_out,
            "total_wait_ms": round(t_wait, 2),
            "zero_token_lines": zero_tok_lines,
        })
        if t_in < min_trace_in or t_out < min_trace_out:
            errs.append(
                f"real_trial_trajectory: milestones/trace.jsonl has insufficient/zero real tokens "
                f"(input_tokens={t_in} < {min_trace_in} or output_tokens={t_out} < {min_trace_out})"
            )
        if ev_count > 0 and zero_tok_lines > int(ev_count * 0.25):
            errs.append(
                f"real_trial_trajectory: milestones/trace.jsonl has {zero_tok_lines}/{ev_count} zero-token events"
            )
        if t_wait <= 0:
            errs.append("real_trial_trajectory: milestones/trace.jsonl total_wait_ms <= 0 (synthetic zero-wait trace)")
        if len(ts_epochs) >= 4:
            deltas = [round(ts_epochs[i + 1] - ts_epochs[i], 3) for i in range(len(ts_epochs) - 1)]
            if deltas and min(deltas) >= 60.0 and (max(deltas) - min(deltas)) <= 0.001:
                errs.append(
                    f"real_trial_trajectory: milestones/trace.jsonl has perfectly uniform synthetic timestamp gaps "
                    f"(all {len(deltas)} deltas == {deltas[0]}s)"
                )

    # 3. Validate structured model trial trajectory log + markdown report
    trial_logs = [
        fp for fp in all_trial_candidates
        if fp.name.lower() != "trace.jsonl"
        and fp.suffix.lower() in (".jsonl", ".json")
        and ("trial" in fp.name.lower() or "events" in fp.name.lower())
        and fp.stat().st_size >= min_log_bytes
    ]
    trial_reports = [
        fp for fp in all_trial_candidates
        if fp.suffix.lower() == ".md"
        and "trial" in fp.name.lower()
        and fp.stat().st_size >= min_rep_bytes
    ]

    best_turns = 0
    best_in_tok = 0
    best_out_tok = 0
    best_dur_ms = 0.0
    found_models: set[str] = set()
    parsed_logs: list[str] = []

    for lp in trial_logs:
        rel_s = lp.relative_to(repo_dir).as_posix()
        txt = lp.read_text(encoding="utf-8", errors="ignore")
        entries: list[dict[str, Any]] = []
        top_obj: dict[str, Any] = {}
        if lp.suffix.lower() == ".jsonl":
            for raw_ln in txt.splitlines():
                s = raw_ln.strip()
                if not s:
                    continue
                try:
                    o = json.loads(s)
                    if isinstance(o, dict):
                        entries.append(o)
                except Exception:
                    continue
        else:
            try:
                parsed = json.loads(txt)
                if isinstance(parsed, list):
                    entries = [x for x in parsed if isinstance(x, dict)]
                elif isinstance(parsed, dict):
                    top_obj = parsed
                    for lk in ("steps", "turns", "events", "trajectory", "actions", "records", "log", "trials"):
                        if isinstance(parsed.get(lk), list):
                            entries = [x for x in parsed[lk] if isinstance(x, dict)]
                            break
            except Exception:
                continue

        if not entries and not top_obj:
            continue
        parsed_logs.append(rel_s)
        best_turns = max(best_turns, len(entries))
        top_in = 0
        top_out = 0
        top_dur = 0.0
        entries_in = 0
        entries_out = 0
        entries_dur = 0.0
        ts_list: list[float] = []
        if top_obj:
            ti, to, td_ms, tmid = _extract_tokens_and_duration(top_obj)
            top_in, top_out, top_dur = ti, to, td_ms
            if tmid and tmid.lower() not in ("scripted", "mock", "dummy", "simulated", "placeholder", "fake", "unknown", "none"):
                found_models.add(tmid)
            ep = _parse_ts_epoch(top_obj.get("timestamp") or top_obj.get("ts") or top_obj.get("started_at"))
            if ep is not None:
                ts_list.append(ep)
        for o in entries:
            i_t, o_t, d_m, mid = _extract_tokens_and_duration(o)
            entries_in += i_t
            entries_out += o_t
            entries_dur += d_m
            if mid and mid.lower() not in ("scripted", "mock", "dummy", "simulated", "placeholder", "fake", "unknown", "none"):
                found_models.add(mid)
            ep = _parse_ts_epoch(o.get("timestamp") or o.get("ts") or o.get("started_at"))
            if ep is not None:
                ts_list.append(ep)
        # Avoid double-counting when both top-level summary and per-turn entries report tokens/duration
        sum_in = entries_in if entries_in > 0 else top_in
        sum_out = entries_out if entries_out > 0 else top_out
        sum_dur = entries_dur if entries_dur > 0 else top_dur
        if sum_dur <= 0 and len(ts_list) >= 2:
            span = max(ts_list) - min(ts_list)
            if span > 0:
                sum_dur = span * 1000.0
        best_in_tok = max(best_in_tok, sum_in)
        best_out_tok = max(best_out_tok, sum_out)
        best_dur_ms = max(best_dur_ms, sum_dur)

    # Also inspect trial markdown reports for explicit real model names if log omitted model field
    report_model_re = re.compile(
        r"\b(?:claude[-_a-z0-9.]+|gpt[-_45o][-_a-z0-9.]*|o[134][-_a-z0-9.]*|gemini[-_a-z0-9.]+|"
        r"deepseek[-_a-z0-9.]+|qwen[-_a-z0-9.]+|llama[-_a-z0-9.]+|kimi[-_a-z0-9.]+|glm[-_a-z0-9.]+|"
        r"codex|sonnet|opus|haiku)\b",
        re.I,
    )
    for rp in trial_reports:
        rtxt = rp.read_text(encoding="utf-8", errors="ignore")
        for m in report_model_re.finditer(rtxt):
            found_models.add(m.group(0))

    if not trial_logs:
        errs.append(
            f"real_trial_trajectory ({cat}): missing structured model trial log "
            f"(*trial*.jsonl / *trial*.json / runs/**/events.jsonl >= {min_log_bytes}B)"
        )
    else:
        if best_turns < min_turns:
            errs.append(
                f"real_trial_trajectory ({cat}): trial log has only {best_turns} step/turn events (require >= {min_turns})"
            )
        if best_in_tok <= 0 or best_out_tok <= 0:
            errs.append(
                f"real_trial_trajectory ({cat}): trial log missing real non-zero token counts "
                f"(input_tokens={best_in_tok}, output_tokens={best_out_tok})"
            )
        if best_dur_ms <= 0:
            errs.append(f"real_trial_trajectory ({cat}): trial log missing real positive elapsed/wait duration")

    if not trial_reports:
        errs.append(
            f"real_trial_trajectory ({cat}): missing non-empty trial report markdown (*trial*.md >= {min_rep_bytes}B)"
        )
    if not found_models:
        errs.append(
            f"real_trial_trajectory ({cat}): trial log/report missing explicit real model identifier "
            "(e.g. model/model_name field naming the evaluated model)"
        )

    info = {
        "executed": True,
        "status": "PASS" if not errs else "FAIL",
        "category": cat,
        "trace_stats": trace_stats,
        "trial_logs": parsed_logs[:5],
        "trial_reports": [rp.relative_to(repo_dir).as_posix() for rp in trial_reports[:5]],
        "max_turns": best_turns,
        "trial_input_tokens": best_in_tok,
        "trial_output_tokens": best_out_tok,
        "trial_duration_ms": round(best_dur_ms, 2),
        "models_detected": sorted(found_models)[:5],
        "confession_hits": confession_hits[:5],
    }
    return errs, info


def evaluate_all_delivery_gates(
    repo_dir: Path,
    category: str,
    config_path: str | Path | None = None,
) -> dict[str, Any]:
    """Run all three engineering quality hard gates and return a unified JSON report."""
    cfg = load_delivery_gates_config(config_path)
    src_errs, src_info = verify_starter_source_floor(repo_dir, category, cfg)
    comp_errs, comp_info = verify_real_component_integration(repo_dir, category, cfg)
    trial_errs, trial_info = verify_real_trial_trajectory(repo_dir, category, cfg)
    errors = src_errs + comp_errs + trial_errs
    return {
        "status": "PASS" if not errors else "FAIL",
        "category": category.upper() if category else "B4",
        "min_critic_score": float(cfg.get("minCriticScore", 9)),
        "starter_source": src_info,
        "component_integration": comp_info,
        "trial_trajectory": trial_info,
        "errors": errors,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Validate ClawHunt high-bar delivery hard gates")
    ap.add_argument("target", help="Path to repository root")
    ap.add_argument("--category", choices=["B4", "B5", "B6"], default="B4")
    ap.add_argument("--config", default="", help="Optional path to guardrails.json")
    args = ap.parse_args(argv)
    target = Path(args.target)
    if not target.is_dir():
        print(json.dumps({"status": "FAIL", "errors": [f"not a directory: {target}"]}, indent=2))
        return 1
    res = evaluate_all_delivery_gates(target, args.category, args.config or None)
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0 if res["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
