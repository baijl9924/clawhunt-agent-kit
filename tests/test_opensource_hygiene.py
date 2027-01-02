#!/usr/bin/env python3
"""Automated open-source release hygiene, secret-leak, and style-neutrality audit."""
import pathlib
import py_compile
import re
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent

FORBIDDEN_LEAK_PATTERNS = [
    ("private_key", re.compile(r"-----BEGIN (?:OPENSSH|RSA|EC|PRIVATE) KEY-----")),
    ("real_clawhunt_key", re.compile(r"\bcph_[A-Za-z0-9_\-]{16,}\b")),
    ("real_github_pat", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("real_github_fine_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("hardcoded_legacy_paths", re.compile(r"(?:/opt/botark-cloud|/srv/muse-shared|/srv/botark-|/root/\.secrets)")),
    ("personal_legacy_ids", re.compile(
        r"\b(?:baijl9924|apexsolver|wudang-qingyun|45\.207\.221\.151|acc_(?:jp|m13|mrcc|y[0-9]|mw)_[a-z0-9_]+|muse-(?:old|w2)-[a-z0-9_-]+)\b",
        re.I,
    )),
]

# Ensure zero prescriptive writing templates, style personas, or typography bans remain anywhere
FORBIDDEN_STYLE_BIAS_PATTERNS = [
    ("gold_v2_formula", re.compile(r"\b(?:gold[-_ ]?v2|airy 7-section|required bid info|dependencies, access & feasible path)\b", re.I)),
    ("prescriptive_persona_tables", re.compile(r"\b(?:PERSONA_STYLES|DELIVERY_PROFILES|INITIAL_COMMIT_TEMPLATES|FOLLOWUP_COMMIT_TEMPLATES|PROMPT_OPENINGS|openingAngle|dirConvention|commitCadence)\b")),
    ("typography_or_length_bans", re.compile(r"\b(?:BOLD_BULLET_RE|PRECHECK_FORBID_WORDS_RE|BANNED_BOILERPLATE|460-640|3,?850-4,?600)\b")),
]

SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv", "state", "secrets", "workspaces", "shared-data", "bin"}
RUNTIME_CONFIG_FILES = {
    "config/guardrails.json",
    "config/fleet.json",
    "config/board.json",
    "config/proxy-hub/config.yaml",
    "config/proxy-hub/feeds.json",
    "config/proxy-hub/backup_slots.json",
}
SELF_FILE = pathlib.Path(__file__).resolve()


class TestOpenSourceHygiene(unittest.TestCase):
    def iter_repo_files(self):
        for fp in sorted(REPO_ROOT.rglob("*")):
            if not fp.is_file():
                continue
            if any(part in SKIP_DIRS for part in fp.parts):
                continue
            if fp.name == ".env" or fp.name.startswith(".env.") and fp.name != ".env.example":
                continue
            rel = fp.relative_to(REPO_ROOT).as_posix()
            if rel in RUNTIME_CONFIG_FILES or ".bak" in fp.name:
                continue
            yield fp

    def test_zero_secrets_or_personal_identifiers(self):
        findings = []
        for fp in self.iter_repo_files():
            if fp.resolve() == SELF_FILE:
                continue
            if fp.name in ("test_worker_and_judge.py", "test_harbor_kit.py", "test_guardrails_and_personas.py"):
                pats = [p for p in FORBIDDEN_LEAK_PATTERNS if p[0] in ("hardcoded_legacy_paths", "personal_legacy_ids")]
            else:
                pats = FORBIDDEN_LEAK_PATTERNS
            txt = fp.read_text(encoding="utf-8", errors="ignore")
            for label, pat in pats:
                m = pat.search(txt)
                if m:
                    findings.append(f"{fp.relative_to(REPO_ROOT)}: {label} -> {m.group(0)[:40]}")
        self.assertEqual(findings, [], "Leak audit findings:\n" + "\n".join(findings))

    def test_zero_prescriptive_style_bias(self):
        findings = []
        for fp in self.iter_repo_files():
            if fp.resolve() == SELF_FILE or fp.name == "test_guardrails_and_personas.py":
                continue
            txt = fp.read_text(encoding="utf-8", errors="ignore")
            for label, pat in FORBIDDEN_STYLE_BIAS_PATTERNS:
                m = pat.search(txt)
                if m:
                    findings.append(f"{fp.relative_to(REPO_ROOT)}: {label} -> {m.group(0)[:40]}")
        self.assertEqual(findings, [], "Style-bias audit findings:\n" + "\n".join(findings))

    def test_all_python_files_compile(self):
        for fp in self.iter_repo_files():
            if fp.suffix == ".py":
                py_compile.compile(str(fp), doraise=True)


if __name__ == "__main__":
    unittest.main()
