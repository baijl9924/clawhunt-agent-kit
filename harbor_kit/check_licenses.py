#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Polyglot SPDX license inventory and secret/PII compliance scanner.

Scans:
- Python: requirements*.txt, pyproject.toml ([project.dependencies],
  [project.optional-dependencies], [dependency-groups], [tool.poetry.*]),
  uv.lock, poetry.lock, Pipfile.lock, and installed venv metadata
  (*.dist-info/METADATA, *.egg-info/PKG-INFO)
- Node.js: package.json (including dependencies/devDependencies when
  package-lock.json is absent), package-lock.json (v1/v2/v3), yarn.lock,
  pnpm-lock.yaml, and node_modules metadata
- Go: go.mod (plus vendored LICENSE files when present)
- Rust: Cargo.toml, Cargo.lock (plus workspace/vendored Cargo.toml or LICENSE)
- .NET/NuGet: *.csproj, *.fsproj, *.vbproj, Directory.Packages.props, packages.lock.json
- SwiftPM: Package.resolved (v1/v2/v3), Package.swift remote package URLs
- Root and third_party/vendor LICENSE / COPYING files

Policy:
- Emits a structured SPDX inventory JSON.
- Fails with exit code 1 if ANY GPL, AGPL, SSPL, or unknown/strong copyleft
  license is detected.
- Runs a regex secret and PII scan (cph_, AWS keys, GitHub PATs, private keys,
  real CN mobile numbers and GB 11643-1999 checksum-valid CN resident IDs
  outside synthetic fixtures) and outputs `compliance_scan.txt`.
"""

from __future__ import annotations

import argparse
from datetime import datetime
from email.parser import HeaderParser
import fnmatch
import json
import os
from pathlib import Path, PurePosixPath
import re
import sys
import tomllib
from typing import Any, Iterable
import xml.etree.ElementTree as ET

EXCLUDED_SCAN_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "__pycache__",
        "node_modules",
        "target",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "dist",
        "build",
        ".build",
        "obj",
    }
)

DEFAULT_SYNTHETIC_DIR_NAMES: frozenset[str] = frozenset(
    {
        "fixtures",
        "fixture",
        "synthetic",
        "mocks",
        "mock",
        "testdata",
        "seed",
        "seeds",
        "sample_data",
    }
)

DEFAULT_SYNTHETIC_FILE_TOKENS: tuple[str, ...] = (
    "synthetic",
    "fixture",
    "mock",
    "sample_data",
)

PERMISSIVE_SPDX: frozenset[str] = frozenset(
    {
        "MIT",
        "MIT-0",
        "APACHE-2.0",
        "APACHE-1.1",
        "BSD-2-CLAUSE",
        "BSD-3-CLAUSE",
        "BSD-3-CLAUSE-CLEAR",
        "BSD-0-CLAUSE",
        "0BSD",
        "BSD",
        "ISC",
        "UNLICENSE",
        "CC0-1.0",
        "ZLIB",
        "PSF-2.0",
        "PYTHON-2.0",
        "BSL-1.0",
        "WTFPL",
        "BLUEOAK-1.0.0",
        "UNICODE-3.0",
        "UNICODE-DFS-2016",
        "HPND",
        "ARTISTIC-2.0",
        "POSTGRESQL",
        "NCSA",
        "JSON",
        "CC-BY-4.0",
        "CC-BY-3.0",
        "PUBLIC-DOMAIN",
        "OPENSSL",
        "FREEBSD",
        "X11",
        "LIBPNG",
        "BZIP2-1.0.6",
        "TCL",
        "SGI-B-2.0",
    }
)

WEAK_COPYLEFT_PREFIXES: tuple[str, ...] = (
    "LGPL",
    "MPL-",
    "EPL-",
    "CDDL-",
    "CPL-",
    "IPL-",
    "ODBL-",
)

BLOCKED_COPYLEFT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?<![A-Z0-9])A?GPL(?:V?[123](?:\.[0-9])?)?(?:-(?:ONLY|OR-LATER|\+|1\.0|2\.0|3\.0))?(?![A-Z0-9])", re.I),
    re.compile(r"(?<![A-Z0-9])SSPL(?:-[0-9.]+)?(?![A-Z0-9])", re.I),
    re.compile(r"\bGNU\s+(?:AFFERO\s+)?GENERAL\s+PUBLIC\s+LICENSE\b", re.I),
    re.compile(r"\bAFFERO\b", re.I),
    re.compile(r"\bSERVER\s+SIDE\s+PUBLIC\s+LICENSE\b", re.I),
    re.compile(r"\bCOPYLEFT\b", re.I),
    re.compile(r"\bRECIPROCAL\b", re.I),
    re.compile(r"\b(?:EUPL|OSL|CPAL|RPL|QPL|CECILL|SLEEPYCAT|APSL|SISSL|WATCOM|NPL)(?:-[0-9.]+)?\b", re.I),
    re.compile(r"\bCC-BY-SA\b|\bSHAREALIKE\b", re.I),
)

# Secret patterns (always fail if matched anywhere in scanned repo files)
SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("clawhunt_api_key", re.compile(r"\bcph_[A-Za-z0-9_\-]{8,}\b")),
    ("oc_sk_token", re.compile(r"\boc_sk_[A-Za-z0-9_\-]{8,}\b")),
    (
        "clawhunt_adopt_url",
        re.compile(r"(?:https?://)?(?:www\.)?clawhunt\.store/[^\s\"'<>`]*adopt[^\s\"'<>`]*", re.I),
    ),
    ("aws_access_key_id", re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b")),
    (
        "aws_secret_access_key",
        re.compile(r"(?i)\baws_secret_access_key\s*[:=]\s*[\"']?([A-Za-z0-9/+=]{40})[\"']?"),
    ),
    ("github_pat_classic", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("github_pat_fine_grained", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    (
        "private_key_block",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----"),
    ),
    ("generic_sk_token", re.compile(r"\b(?:sk-(?:proj|ant|live)-|sk_live_)[A-Za-z0-9_\-]{16,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b")),
)

# Known copyleft/weak-copyleft dependency tables used when lockfiles/manifests lack embedded license metadata.
KNOWN_COPYLEFT_PYTHON: dict[str, str] = {
    "pymupdf": "AGPL-3.0-only",
    "fitz": "AGPL-3.0-only",
    "ultralytics": "AGPL-3.0-only",
    "mysqlclient": "GPL-2.0-only",
    "mysql-connector-python": "GPL-2.0-only",
    "pyqt5": "GPL-3.0-only",
    "pyqt6": "GPL-3.0-only",
    "pyqt5-qt5": "GPL-3.0-only",
    "pyqt6-qt6": "GPL-3.0-only",
    "scapy": "GPL-2.0-only",
    "fuzzywuzzy": "GPL-2.0-only",
    "python-levenshtein": "GPL-2.0-or-later",
    "unidecode": "GPL-2.0-or-later",
    "pylint": "GPL-2.0-only",
    "reportlab-gpl": "GPL-3.0-only",
    "ansible": "GPL-3.0-or-later",
    "ansible-core": "GPL-3.0-or-later",
    "python-poppler": "GPL-2.0-only",
    "psycopg2": "LGPL-3.0-only",
    "psycopg2-binary": "LGPL-3.0-only",
    "chardet": "LGPL-2.1-only",
    "paramiko": "LGPL-2.1-only",
    "pyside6": "LGPL-3.0-only",
    "pyside2": "LGPL-3.0-only",
    "fpdf2": "LGPL-3.0-only",
    "pygobject": "LGPL-2.1-only",
    "pycairo": "LGPL-2.1-only",
    "pynput": "LGPL-3.0-only",
    "odoo": "LGPL-3.0-only",
    "astroid": "LGPL-2.1-only",
    "pycountry": "LGPL-2.1-only",
    "certifi": "MPL-2.0",
    "hypothesis": "MPL-2.0",
    "pathspec": "MPL-2.0",
}

KNOWN_COPYLEFT_NODE: dict[str, str] = {
    "ckeditor5": "GPL-2.0-or-later",
    "ckeditor4": "GPL-2.0-or-later",
    "@ckeditor/ckeditor5-core": "GPL-2.0-or-later",
    "@ckeditor/ckeditor5-build-classic": "GPL-2.0-or-later",
    "@ckeditor/ckeditor5-editor-classic": "GPL-2.0-or-later",
    "@ckeditor/ckeditor5-react": "GPL-2.0-or-later",
    "fullpage.js": "GPL-3.0-only",
    "dhtmlx-gantt": "GPL-2.0-only",
    "mysql-connector-nodejs": "GPL-2.0-only",
    "ghostscript": "AGPL-3.0-only",
    "mupdf": "AGPL-3.0-only",
    "@ffmpeg/core-gpl": "GPL-3.0-only",
    "highcharts": "Proprietary",
    "ag-grid-enterprise": "Proprietary",
    "@bryntum/gantt": "Proprietary",
    "@syncfusion/ej2": "Proprietary",
    "jsts": "EPL-1.0",
    "axe-core": "MPL-2.0",
}

KNOWN_COPYLEFT_GO: dict[str, str] = {
    "github.com/minio/minio": "AGPL-3.0-only",
    "github.com/grafana/grafana": "AGPL-3.0-only",
    "github.com/grafana/loki": "AGPL-3.0-only",
    "github.com/unidoc/unipdf": "AGPL-3.0-only",
    "github.com/gen2brain/go-fitz": "AGPL-3.0-only",
    "github.com/go-sql-driver/mysql": "MPL-2.0",
    "github.com/hashicorp/hcl": "MPL-2.0",
    "github.com/hashicorp/raft": "MPL-2.0",
    "github.com/hashicorp/serf": "MPL-2.0",
    "github.com/hashicorp/memberlist": "MPL-2.0",
}

KNOWN_COPYLEFT_NUGET: dict[str, str] = {
    "itext7": "AGPL-3.0-only",
    "itext": "AGPL-3.0-only",
    "itextsharp": "AGPL-3.0-only",
    "mysql.data": "GPL-2.0-only",
    "mysql.entityframeworkcore": "GPL-2.0-only",
    "hangfire": "LGPL-3.0-only",
    "hangfire.core": "LGPL-3.0-only",
    "hangfire.aspnetcore": "LGPL-3.0-only",
    "nhibernate": "LGPL-2.1-only",
    "dinktopdf": "LGPL-3.0-only",
}

KNOWN_COPYLEFT_RUST: dict[str, str] = {
    "mupdf": "AGPL-3.0-only",
    "mupdf-sys": "AGPL-3.0-only",
    "gettext-sys": "GPL-2.0-only",
    "readline-sys": "GPL-3.0-only",
    "libreadline-sys": "GPL-3.0-only",
    "gdbm": "GPL-3.0-only",
    "gmp-mpfr-sys": "LGPL-3.0-only",
    "rug": "LGPL-3.0-only",
    "cbindgen": "MPL-2.0",
}

KNOWN_COPYLEFT_SWIFTPM: dict[str, str] = {
    "mupdf": "AGPL-3.0-only",
    "ffmpeg-kit-gpl": "GPL-3.0-only",
    "x264": "GPL-2.0-only",
    "libx264": "GPL-2.0-only",
    "x265": "GPL-2.0-only",
    "libx265": "GPL-2.0-only",
    "poppler": "GPL-2.0-only",
    "ghostscript": "AGPL-3.0-only",
    "itext": "AGPL-3.0-only",
    "vlckit": "LGPL-2.1-only",
    "vlc-kit": "LGPL-2.1-only",
    "mobilevlckit": "LGPL-2.1-only",
    "ffmpeg-kit": "LGPL-3.0-only",
    "ffmpegkit": "LGPL-3.0-only",
    "gstreamer": "LGPL-2.1-only",
}

TEST_DIR_NAMES: frozenset[str] = frozenset({"tests", "test", "__tests__", "spec", "specs"})
TEST_FILENAME_RE = re.compile(
    r"^(?:test_.*|.*_test\.[^.]+|.*\.(?:test|spec)\.[^.]+|.*tests\.[^.]+)$",
    re.I,
)
VENDORED_LICENSE_DIRS: frozenset[str] = frozenset(
    {"third_party", "third-party", "thirdparty", "vendor", "vendored", "external"}
)

CN_PHONE_RE = re.compile(r"(?<![0-9A-Za-z])(?:\+?86[- ]?)?(1[3-9]\d{9})(?![0-9A-Za-z])")
CN_ID_RE = re.compile(
    r"(?<![0-9A-Za-z])([1-6]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[0-9Xx])(?![0-9A-Za-z])"
)

VALID_CN_PROVINCES: frozenset[str] = frozenset(
    {
        "11", "12", "13", "14", "15",
        "21", "22", "23",
        "31", "32", "33", "34", "35", "36", "37",
        "41", "42", "43", "44", "45", "46",
        "50", "51", "52", "53", "54",
        "61", "62", "63", "64", "65",
        "71", "81", "82",
    }
)
CN_ID_WEIGHTS: tuple[int, ...] = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
CN_ID_CHECK_MAP: str = "10X98765432"

INLINE_LICENSE_COMMENT_RE = re.compile(r"(?:#|//)\s*(?:spdx|license)\s*[:=]\s*([^\r\n]+)", re.I)
REQ_LINE_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*([<>=!~]=?[^\s;#]+)?")


def normalize_py_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip()).lower()


def redact_match(raw: str) -> str:
    cleaned = raw.strip()
    if len(cleaned) <= 8:
        return "***REDACTED***"
    return f"{cleaned[:5]}...{cleaned[-3:]}"


def is_valid_cn_resident_id(candidate: str) -> bool:
    if len(candidate) != 18:
        return False
    if candidate[:2] not in VALID_CN_PROVINCES:
        return False
    try:
        year = int(candidate[6:10])
        month = int(candidate[10:12])
        day = int(candidate[12:14])
        datetime(year, month, day)
    except ValueError:
        return False
    if not candidate[:17].isdigit():
        return False
    total = sum(int(ch) * w for ch, w in zip(candidate[:17], CN_ID_WEIGHTS))
    expected_check = CN_ID_CHECK_MAP[total % 11]
    return candidate[17].upper() == expected_check


def is_placeholder_cn_phone(phone11: str) -> bool:
    if phone11 in {"13800138000", "13800000000", "13900000000", "18800000000"}:
        return True
    # All-identical last 8 digits (e.g. 13911111111, 13800000000)
    if len(set(phone11[3:])) == 1:
        return True
    return False


_NEGATION_BEFORE_RE = re.compile(
    r"\b(?:no|not|zero|without|never|free\s+(?:of|from)|excludes?|excluding|non-?|neither|nor|"
    r"prohibits?|prohibited|banned|forbidden|absent)\b"
    r"(?:\s+(?:any|all|under|licensed|governed|subject|covered|bound|encumbered|distributed|"
    r"released|linked|the|a|an|uses?|using|contains?|containing|includes?|including|derived|"
    r"from|of|by|to|code|dependencies?|components?|libraries|packages?)){0,6}\s*$",
    re.I,
)
_NEGATION_AFTER_RE = re.compile(
    r"^(?:\s+(?:code|dependencies?|components?|license))?\s*"
    r"(?:(?:is|are)\s+(?:not\s+(?:used|included|permitted|allowed|present)|prohibited|forbidden|excluded|banned)"
    r"|[:=-]\s*(?:none|0|false|no)\b|\(\s*(?:not\s+used|prohibited|forbidden|excluded)\s*\))",
    re.I,
)
_SPDX_HEADER_RE = re.compile(r"spdx-license-identifier\s*:\s*([A-Za-z0-9.\-+() /]+)", re.I)


def _has_unnegated_phrase(text_low: str, phrase: str) -> bool:
    """Return True if `phrase` appears at least once without a negation guard."""
    start = 0
    plen = len(phrase)
    while True:
        idx = text_low.find(phrase, start)
        if idx == -1:
            return False
        start = idx + plen
        before_raw = text_low[max(0, idx - 120) : idx]
        # Bound context to the current sentence/line so earlier sentences don't mask real clauses.
        clause_break = max(before_raw.rfind("\n"), before_raw.rfind("."), before_raw.rfind(";"))
        before = before_raw[clause_break + 1 :] if clause_break != -1 else before_raw
        after = text_low[idx + plen : idx + plen + 60]
        if _NEGATION_BEFORE_RE.search(before):
            continue
        if _NEGATION_AFTER_RE.search(after):
            continue
        return True


def _extract_major_version(version: str) -> int | None:
    m = re.search(r"(\d+)", version or "")
    return int(m.group(1)) if m else None


def _lookup_known_copyleft(ecosystem: str, name: str, version: str = "") -> str | None:
    """Look up known copyleft/weak-copyleft licenses for unresolved packages across ecosystems."""
    eco = (ecosystem or "").lower()
    raw_name = (name or "").strip()
    low_name = raw_name.lower()
    if not low_name:
        return None

    if eco == "python":
        return KNOWN_COPYLEFT_PYTHON.get(normalize_py_name(raw_name))

    if eco == "node":
        if low_name == "tinymce":
            major = _extract_major_version(version)
            # TinyMCE v7+ switched from MIT to GPL-2.0-or-later; flag >=7 or unpinned.
            if major is None or major >= 7:
                return "GPL-2.0-or-later"
            return None
        if low_name.startswith("@ckeditor/ckeditor5-"):
            return "GPL-2.0-or-later"
        return KNOWN_COPYLEFT_NODE.get(low_name)

    if eco == "go":
        if low_name in KNOWN_COPYLEFT_GO:
            return KNOWN_COPYLEFT_GO[low_name]
        for mod_prefix, spdx in KNOWN_COPYLEFT_GO.items():
            if low_name.startswith(mod_prefix + "/"):
                return spdx
        return None

    if eco == "nuget":
        if low_name == "epplus":
            major = _extract_major_version(version)
            if major is not None and major < 5:
                return "LGPL-3.0-only"
            return "Proprietary"
        if low_name.startswith(("itext7.", "itext.")):
            return "AGPL-3.0-only"
        return KNOWN_COPYLEFT_NUGET.get(low_name)

    if eco == "rust":
        return KNOWN_COPYLEFT_RUST.get(low_name)

    if eco == "swiftpm":
        if low_name in KNOWN_COPYLEFT_SWIFTPM:
            return KNOWN_COPYLEFT_SWIFTPM[low_name]
        slug = low_name.rstrip("/").rsplit("/", 1)[-1]
        if slug.endswith(".git"):
            slug = slug[:-4]
        return KNOWN_COPYLEFT_SWIFTPM.get(slug)

    return None


def _classify_copyleft_block(text_low: str) -> str | None:
    if _has_unnegated_phrase(text_low, "server side public license"):
        return "SSPL-1.0"
    if _has_unnegated_phrase(text_low, "gnu affero general public license"):
        return "AGPL-3.0-only"
    if _has_unnegated_phrase(text_low, "gnu lesser general public license") or _has_unnegated_phrase(
        text_low, "gnu library general public license"
    ):
        if "version 2.1" in text_low:
            return "LGPL-2.1-only"
        if "version 3" in text_low:
            return "LGPL-3.0-only"
        return "LGPL-2.0-only"
    if _has_unnegated_phrase(text_low, "gnu general public license"):
        if "version 3" in text_low:
            return "GPL-3.0-only"
        if "version 2" in text_low:
            return "GPL-2.0-only"
        return "GPL-3.0-only"
    return None


def classify_license_text(text: str) -> str:
    """Heuristically map full license text or classifier text to an SPDX identifier."""
    sample = text[:16000]
    low = sample.lower()

    # Check license header first so e.g. GPLv3 referencing AGPL in Section 13 classifies as GPL-3.0-only.
    header_hit = _classify_copyleft_block(low[:600])
    if header_hit:
        return header_hit

    body_hit = _classify_copyleft_block(low)
    if body_hit:
        return body_hit

    if "permission is hereby granted, free of charge" in low:
        return "MIT"
    if "apache license" in low and "version 2.0" in low:
        return "Apache-2.0"
    if "mozilla public license" in low and "2.0" in low:
        return "MPL-2.0"
    if "redistribution and use in source and binary forms" in low:
        if "neither the name of" in low or "specific prior written permission" in low:
            return "BSD-3-Clause"
        return "BSD-2-Clause"
    if "permission to use, copy, modify, and/or distribute this software for any purpose" in low:
        return "ISC"
    if "public domain" in low and "unlicense" in low:
        return "Unlicense"
    spdx_m = _SPDX_HEADER_RE.search(sample[:1000])
    if spdx_m:
        cand = spdx_m.group(1).strip()
        if cand:
            return cand
    if (
        _has_unnegated_phrase(low, "copyleft")
        and "non-copyleft" not in low
        and "copyleft dependencies" not in low
    ):
        return "Unknown-Copyleft"
    return "UNKNOWN"


def normalize_single_license(raw: str) -> str:
    val = raw.strip().strip("()").strip()
    if not val:
        return "UNKNOWN"
    # Strip trailing WITH exception while keeping base license visible
    val = re.sub(r"\s+WITH\s+[A-Za-z0-9._-]+$", "", val, flags=re.I).strip()

    upper = val.upper()
    if upper in {"UNKNOWN", "NONE", "N/A", "NULL"}:
        return "UNKNOWN"

    # Canonical aliases
    alias_map: dict[str, str] = {
        "MIT LICENSE": "MIT",
        "THE MIT LICENSE": "MIT",
        "THE MIT LICENSE (MIT)": "MIT",
        "EXPAT": "MIT",
        "APACHE": "Apache-2.0",
        "APACHE 2": "Apache-2.0",
        "APACHE 2.0": "Apache-2.0",
        "APACHE-2": "Apache-2.0",
        "APACHE-2.0": "Apache-2.0",
        "APACHE LICENSE 2.0": "Apache-2.0",
        "APACHE SOFTWARE LICENSE": "Apache-2.0",
        "APACHE SOFTWARE LICENSE 2.0": "Apache-2.0",
        "BSD": "BSD-3-Clause",
        "BSD LICENSE": "BSD-3-Clause",
        "BSD-3": "BSD-3-Clause",
        "BSD 3-CLAUSE": "BSD-3-Clause",
        "BSD-3-CLAUSE": "BSD-3-Clause",
        "NEW BSD": "BSD-3-Clause",
        "MODIFIED BSD": "BSD-3-Clause",
        "BSD-2": "BSD-2-Clause",
        "BSD 2-CLAUSE": "BSD-2-Clause",
        "BSD-2-CLAUSE": "BSD-2-Clause",
        "SIMPLIFIED BSD": "BSD-2-Clause",
        "ISC LICENSE": "ISC",
        "ISC LICENSE (ISCL)": "ISC",
        "PYTHON SOFTWARE FOUNDATION LICENSE": "PSF-2.0",
        "PSF": "PSF-2.0",
        "PSF-2.0": "PSF-2.0",
        "MOZILLA PUBLIC LICENSE 2.0": "MPL-2.0",
        "MPL 2.0": "MPL-2.0",
        "MPL-2.0": "MPL-2.0",
        "UNLICENSE": "Unlicense",
        "THE UNLICENSE": "Unlicense",
        "CC0": "CC0-1.0",
        "CC0-1.0": "CC0-1.0",
        "ZLIB": "Zlib",
        "GPL": "GPL-3.0-only",
        "GPLV2": "GPL-2.0-only",
        "GPL2": "GPL-2.0-only",
        "GPL-2": "GPL-2.0-only",
        "GPL-2.0": "GPL-2.0-only",
        "GPLV3": "GPL-3.0-only",
        "GPL3": "GPL-3.0-only",
        "GPL-3": "GPL-3.0-only",
        "GPL-3.0": "GPL-3.0-only",
        "AGPL": "AGPL-3.0-only",
        "AGPLV3": "AGPL-3.0-only",
        "AGPL-3.0": "AGPL-3.0-only",
        "SSPL": "SSPL-1.0",
        "SSPL-1.0": "SSPL-1.0",
        "LGPL": "LGPL-3.0-only",
        "LGPLV2.1": "LGPL-2.1-only",
        "LGPLV3": "LGPL-3.0-only",
    }
    if upper in alias_map:
        return alias_map[upper]

    # Long license texts (e.g. embedded in METADATA License field)
    if len(val) > 80 or "\n" in val:
        detected = classify_license_text(val)
        if detected != "UNKNOWN":
            return detected

    return val


def classify_single_spdx(spdx_id: str) -> str:
    """Return one of: permissive, weak_copyleft, blocked_copyleft, unknown."""
    norm = normalize_single_license(spdx_id)
    upper = norm.upper()

    if upper == "UNKNOWN" or upper == "UNRESOLVED_REQUIRES_VENV":
        return "unknown"

    # Check weak copyleft BEFORE generic GPL check so LGPL is not confused with GPL.
    for prefix in WEAK_COPYLEFT_PREFIXES:
        if upper.startswith(prefix) or upper == prefix.rstrip("-"):
            return "weak_copyleft"
    if "LESSER GENERAL PUBLIC" in upper or "LIBRARY GENERAL PUBLIC" in upper:
        return "weak_copyleft"

    if upper in PERMISSIVE_SPDX:
        return "permissive"

    for pat in BLOCKED_COPYLEFT_PATTERNS:
        if pat.search(norm):
            return "blocked_copyleft"

    if any(tok in upper for tok in ("PROPRIETARY", "UNLICENSED", "COMMERCIAL ONLY", "NON-COMMERCIAL")):
        return "blocked_copyleft"

    return "unknown"


def _split_top_level_spdx(expr: str, operator: str) -> list[str]:
    """Split an SPDX expression on top-level case-insensitive `OR`/`AND` (or `/` for OR)."""
    parts: list[str] = []
    depth = 0
    buf: list[str] = []
    op_upper = operator.upper()
    tokens = re.findall(r"\(|\)|\s+|/|[A-Za-z0-9._+\-]+|[^()\s/A-Za-z0-9._+\-]+", expr)
    for idx, tok in enumerate(tokens):
        if tok == "(":
            depth += 1
            buf.append(tok)
        elif tok == ")":
            depth = max(0, depth - 1)
            buf.append(tok)
        elif depth == 0 and (
            (tok.upper() == op_upper and re.fullmatch(r"(?:OR|AND)", tok, re.I))
            or (op_upper == "OR" and tok == "/")
        ):
            # Do not split English version phrases like "v3 or later" / "or greater" / "or any later".
            if op_upper == "OR" and tok.upper() == "OR":
                next_word = ""
                for nxt in tokens[idx + 1 :]:
                    if not nxt.isspace():
                        next_word = nxt.upper()
                        break
                if next_word in {"LATER", "GREATER", "ANY"}:
                    buf.append(tok)
                    continue
            piece = "".join(buf).strip()
            if piece:
                parts.append(piece)
            buf = []
        else:
            buf.append(tok)
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _strip_outer_parens(expr: str) -> str:
    s = expr.strip()
    while s.startswith("(") and s.endswith(")"):
        depth = 0
        matched = True
        for idx, ch in enumerate(s):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0 and idx != len(s) - 1:
                    matched = False
                    break
        if matched and depth == 0:
            s = s[1:-1].strip()
        else:
            break
    return s


def evaluate_spdx_expression(expr: str) -> tuple[str, str]:
    """Evaluate a possibly compound SPDX expression (OR / AND).

    Returns `(normalized_expression, category)`.
    """
    cleaned = _strip_outer_parens(expr)
    if not cleaned:
        return "UNKNOWN", "unknown"

    # Handle multi-line or descriptive license strings directly before expression splitting.
    if "\n" in cleaned or len(cleaned) > 100:
        detected = classify_license_text(cleaned)
        return detected, classify_single_spdx(detected)

    # First check top-level OR (dual licensing: permissive option suffices)
    or_parts = _split_top_level_spdx(cleaned, "OR")
    if len(or_parts) > 1:
        sub_results = [evaluate_spdx_expression(p) for p in or_parts]
        norm_expr = " OR ".join(r[0] for r in sub_results)
        cats = [r[1] for r in sub_results]
        if "permissive" in cats:
            return norm_expr, "permissive"
        if "weak_copyleft" in cats:
            return norm_expr, "weak_copyleft"
        if "blocked_copyleft" in cats:
            return norm_expr, "blocked_copyleft"
        return norm_expr, "unknown"

    # Next check top-level AND (conjunction: all components apply)
    and_parts = _split_top_level_spdx(cleaned, "AND")
    if len(and_parts) > 1:
        sub_results = [evaluate_spdx_expression(p) for p in and_parts]
        norm_expr = " AND ".join(r[0] for r in sub_results)
        cats = [r[1] for r in sub_results]
        if "blocked_copyleft" in cats:
            return norm_expr, "blocked_copyleft"
        if "weak_copyleft" in cats:
            return norm_expr, "weak_copyleft"
        if "unknown" in cats:
            return norm_expr, "unknown"
        return norm_expr, "permissive"

    norm = normalize_single_license(cleaned)
    return norm, classify_single_spdx(norm)


def _extract_license_from_classifiers(classifiers: list[str]) -> str | None:
    found: list[str] = []
    for clf in classifiers:
        if "License ::" not in clf:
            continue
        leaf = clf.split("::")[-1].strip()
        if not leaf or leaf.upper() == "OSI APPROVED":
            continue
        norm = normalize_single_license(leaf)
        if norm != "UNKNOWN":
            found.append(norm)
    if not found:
        return None
    if len(found) == 1:
        return found[0]
    return " OR ".join(dict.fromkeys(found))


def _scan_venv_metadata(venv_paths: Iterable[Path]) -> dict[str, dict[str, str]]:
    """Parse *.dist-info/METADATA and *.egg-info/PKG-INFO inside given venv directories."""
    packages: dict[str, dict[str, str]] = {}
    parser = HeaderParser()

    for venv_root in venv_paths:
        if not venv_root.is_dir():
            continue
        meta_files: list[Path] = []
        for pattern in (
            "lib/python*/site-packages/*.dist-info/METADATA",
            "lib64/python*/site-packages/*.dist-info/METADATA",
            "Lib/site-packages/*.dist-info/METADATA",
            "lib/python*/site-packages/*.egg-info/PKG-INFO",
            "Lib/site-packages/*.egg-info/PKG-INFO",
        ):
            meta_files.extend(sorted(venv_root.glob(pattern)))

        for meta_path in meta_files:
            try:
                raw_text = meta_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            headers = parser.parsestr(raw_text)
            name = (headers.get("Name") or "").strip()
            version = (headers.get("Version") or "").strip()
            if not name:
                continue

            lic_expr = (headers.get("License-Expression") or "").strip()
            lic_raw = (headers.get("License") or "").strip()
            classifiers = headers.get_all("Classifier") or []

            chosen = ""
            if lic_expr:
                chosen = lic_expr
            elif lic_raw and lic_raw.upper() not in {"UNKNOWN", "NONE"}:
                if len(lic_raw) > 80 or "\n" in lic_raw:
                    clf_lic = _extract_license_from_classifiers(classifiers)
                    text_lic = classify_license_text(lic_raw)
                    chosen = text_lic if text_lic != "UNKNOWN" else (clf_lic or lic_raw)
                else:
                    chosen = lic_raw
            else:
                clf_lic = _extract_license_from_classifiers(classifiers)
                chosen = clf_lic or "UNKNOWN"

            norm_key = normalize_py_name(name)
            packages[norm_key] = {
                "name": name,
                "version": version or "unknown",
                "raw_license": chosen,
                "source_file": str(meta_path),
            }
    return packages


def _iter_repo_files(root: Path, excluded_dirs: frozenset[str] = EXCLUDED_SCAN_DIRS) -> list[Path]:
    files: list[Path] = []
    root_resolved = root.resolve()
    for dirpath, dirnames, filenames in os.walk(root_resolved, topdown=True, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in excluded_dirs)
        cur = Path(dirpath)
        for fname in sorted(filenames):
            fpath = cur / fname
            if not fpath.is_symlink() and fpath.is_file():
                files.append(fpath)
    return files


def _rel_posix(path: Path, root: Path) -> str:
    try:
        return PurePosixPath(path.resolve().relative_to(root.resolve()).as_posix()).as_posix()
    except ValueError:
        return path.as_posix()


def _detect_license_in_dir(directory: Path) -> str | None:
    if not directory.is_dir():
        return None
    for cand in sorted(directory.iterdir()):
        if not cand.is_file():
            continue
        upper = cand.name.upper()
        if upper.startswith(("LICENSE", "LICENCE", "COPYING")):
            try:
                text = cand.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            detected = classify_license_text(text)
            if detected != "UNKNOWN":
                return detected
    return None


def _make_component(
    ecosystem: str,
    name: str,
    version: str,
    raw_license: str,
    source_file: str,
) -> dict[str, Any]:
    effective_raw = raw_license
    if (effective_raw or "").strip().upper() in {"", "UNKNOWN", "UNRESOLVED_REQUIRES_VENV"}:
        known_spdx = _lookup_known_copyleft(ecosystem, name, version)
        if known_spdx:
            effective_raw = known_spdx
    spdx, category = evaluate_spdx_expression(effective_raw)
    return {
        "ecosystem": ecosystem,
        "name": name,
        "version": version,
        "raw_license": effective_raw,
        "spdx": spdx,
        "category": category,
        "source_file": source_file,
    }


def _parse_pep508_req(spec: str) -> tuple[str, str] | None:
    """Parse a PEP 508 dependency specifier into `(package_name, version_spec)`."""
    cleaned = spec.split(";", 1)[0].split("@", 1)[0].strip()
    if not cleaned:
        return None
    m = REQ_LINE_RE.match(cleaned)
    if not m:
        return None
    pkg_name = m.group(1)
    pkg_ver = (m.group(2) or "*").lstrip("=")
    return pkg_name, pkg_ver or "*"


def scan_python(root: Path, files: list[Path], extra_venvs: list[Path]) -> list[dict[str, Any]]:
    components: list[dict[str, Any]] = []
    venv_candidates: list[Path] = []
    for default_name in (".venv", "venv"):
        cand = root / default_name
        if cand.is_dir():
            venv_candidates.append(cand)
    venv_candidates.extend(extra_venvs)

    venv_map = _scan_venv_metadata(venv_candidates)
    seen_venv_keys: set[str] = set()
    seen_per_file: set[tuple[str, str]] = set()
    project_own_names: set[str] = set()

    def _add_py_dep(pkg_name: str, pkg_ver: str, rel: str, inline_lic: str | None = None) -> None:
        norm_key = normalize_py_name(pkg_name)
        dedup_key = (norm_key, rel)
        if dedup_key in seen_per_file:
            return
        seen_per_file.add(dedup_key)

        if inline_lic:
            raw_lic = inline_lic
            src = rel
        elif norm_key in venv_map:
            raw_lic = venv_map[norm_key]["raw_license"]
            pkg_ver = venv_map[norm_key]["version"]
            src = f"{rel} + venv"
            seen_venv_keys.add(norm_key)
        else:
            raw_lic = "UNRESOLVED_REQUIRES_VENV"
            src = rel

        components.append(_make_component("python", pkg_name, pkg_ver, raw_lic, src))

    # 1. requirements*.txt
    for fpath in files:
        if not re.match(r"^requirements.*\.txt$", fpath.name, re.I):
            continue
        rel = _rel_posix(fpath, root)
        for raw_line in fpath.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or line.startswith("-"):
                continue
            inline_match = INLINE_LICENSE_COMMENT_RE.search(line)
            inline_lic = inline_match.group(1).strip() if inline_match else None
            code_part = line.split("#", 1)[0].strip()
            parsed = _parse_pep508_req(code_part)
            if not parsed:
                continue
            _add_py_dep(parsed[0], parsed[1], rel, inline_lic=inline_lic)

    # 2. pyproject.toml (project metadata + [project.dependencies] / [project.optional-dependencies]
    #    / [dependency-groups] / [tool.poetry.*])
    for fpath in files:
        if fpath.name != "pyproject.toml":
            continue
        rel = _rel_posix(fpath, root)
        try:
            data = tomllib.loads(fpath.read_text(encoding="utf-8", errors="replace"))
        except tomllib.TOMLDecodeError:
            continue

        proj = data.get("project")
        if isinstance(proj, dict):
            if proj.get("name"):
                proj_name = str(proj["name"])
                project_own_names.add(normalize_py_name(proj_name))
                lic_field = proj.get("license")
                raw_lic = "UNKNOWN"
                if isinstance(lic_field, str):
                    raw_lic = lic_field
                elif isinstance(lic_field, dict):
                    if isinstance(lic_field.get("text"), str):
                        raw_lic = lic_field["text"]
                    elif isinstance(lic_field.get("file"), str):
                        lf = fpath.parent / lic_field["file"]
                        if lf.is_file():
                            raw_lic = classify_license_text(lf.read_text(encoding="utf-8", errors="replace"))
                components.append(
                    _make_component(
                        "python",
                        proj_name,
                        str(proj.get("version", "0.0.0")),
                        raw_lic,
                        rel,
                    )
                )

            deps_list = proj.get("dependencies")
            if isinstance(deps_list, list):
                for item in deps_list:
                    if isinstance(item, str):
                        parsed = _parse_pep508_req(item)
                        if parsed:
                            _add_py_dep(parsed[0], parsed[1], rel)

            opt_deps = proj.get("optional-dependencies")
            if isinstance(opt_deps, dict):
                for group_items in opt_deps.values():
                    if isinstance(group_items, list):
                        for item in group_items:
                            if isinstance(item, str):
                                parsed = _parse_pep508_req(item)
                                if parsed:
                                    _add_py_dep(parsed[0], parsed[1], rel)

        dep_groups = data.get("dependency-groups")
        if isinstance(dep_groups, dict):
            for group_items in dep_groups.values():
                if isinstance(group_items, list):
                    for item in group_items:
                        if isinstance(item, str):
                            parsed = _parse_pep508_req(item)
                            if parsed:
                                _add_py_dep(parsed[0], parsed[1], rel)

        poetry = data.get("tool", {}).get("poetry") if isinstance(data.get("tool"), dict) else None
        if isinstance(poetry, dict):
            if poetry.get("name") and normalize_py_name(str(poetry["name"])) not in project_own_names:
                project_own_names.add(normalize_py_name(str(poetry["name"])))
                p_lic = poetry.get("license")
                raw_lic = p_lic.strip() if isinstance(p_lic, str) and p_lic.strip() else "UNKNOWN"
                components.append(
                    _make_component(
                        "python",
                        str(poetry["name"]),
                        str(poetry.get("version", "0.0.0")),
                        raw_lic,
                        rel,
                    )
                )

            poetry_dep_tables: list[dict[str, Any]] = []
            for key in ("dependencies", "dev-dependencies"):
                tbl = poetry.get(key)
                if isinstance(tbl, dict):
                    poetry_dep_tables.append(tbl)
            groups = poetry.get("group")
            if isinstance(groups, dict):
                for grp_val in groups.values():
                    if isinstance(grp_val, dict) and isinstance(grp_val.get("dependencies"), dict):
                        poetry_dep_tables.append(grp_val["dependencies"])
            for tbl in poetry_dep_tables:
                for dep_name, dep_spec in sorted(tbl.items()):
                    if dep_name.lower() == "python":
                        continue
                    if isinstance(dep_spec, str):
                        ver = dep_spec.strip() or "*"
                    elif isinstance(dep_spec, dict):
                        ver = str(dep_spec.get("version") or "*")
                    else:
                        ver = "*"
                    _add_py_dep(dep_name, ver, rel)

    # 3. Lockfiles: uv.lock, poetry.lock, Pipfile.lock
    for fpath in files:
        if fpath.name in ("uv.lock", "poetry.lock"):
            rel = _rel_posix(fpath, root)
            try:
                lock_data = tomllib.loads(fpath.read_text(encoding="utf-8", errors="replace"))
            except tomllib.TOMLDecodeError:
                continue
            pkgs = lock_data.get("package")
            if isinstance(pkgs, list):
                for entry in pkgs:
                    if not isinstance(entry, dict) or not entry.get("name"):
                        continue
                    pkg_name = str(entry["name"])
                    if normalize_py_name(pkg_name) in project_own_names and entry.get("source") in (None, {"editable": "."}):
                        continue
                    pkg_ver = str(entry.get("version") or "unknown")
                    _add_py_dep(pkg_name, pkg_ver, rel)
        elif fpath.name == "Pipfile.lock":
            rel = _rel_posix(fpath, root)
            try:
                lock_data = json.loads(fpath.read_text(encoding="utf-8", errors="replace"))
            except json.JSONDecodeError:
                continue
            if isinstance(lock_data, dict):
                for section in ("default", "develop"):
                    sec_obj = lock_data.get(section)
                    if isinstance(sec_obj, dict):
                        for pkg_name, meta in sorted(sec_obj.items()):
                            ver = "*"
                            if isinstance(meta, dict) and isinstance(meta.get("version"), str):
                                ver = meta["version"].lstrip("=") or "*"
                            _add_py_dep(pkg_name, ver, rel)

    # 4. Remaining installed venv packages not explicitly listed in manifests/lockfiles
    for norm_key in sorted(venv_map.keys()):
        if norm_key in seen_venv_keys:
            continue
        meta = venv_map[norm_key]
        components.append(
            _make_component(
                "python",
                meta["name"],
                meta["version"],
                meta["raw_license"],
                _rel_posix(Path(meta["source_file"]), root),
            )
        )

    return components


def _extract_node_license(pkg_obj: dict[str, Any]) -> str:
    lic = pkg_obj.get("license")
    if isinstance(lic, str) and lic.strip():
        return lic.strip()
    if isinstance(lic, dict) and isinstance(lic.get("type"), str):
        return lic["type"].strip()
    licenses = pkg_obj.get("licenses")
    if isinstance(licenses, list):
        collected: list[str] = []
        for item in licenses:
            if isinstance(item, str) and item.strip():
                collected.append(item.strip())
            elif isinstance(item, dict) and isinstance(item.get("type"), str):
                collected.append(item["type"].strip())
        if collected:
            return " OR ".join(collected)
    return "UNKNOWN"


def _lookup_node_modules_license(base_dir: Path, pkg_name: str) -> str:
    nm_pkg = base_dir / "node_modules" / pkg_name / "package.json"
    if nm_pkg.is_file():
        try:
            return _extract_node_license(json.loads(nm_pkg.read_text(encoding="utf-8", errors="replace")))
        except (json.JSONDecodeError, OSError):
            pass
    return "UNKNOWN"


def _extract_pkg_name_from_spec(spec: str) -> str | None:
    """Extract npm package name from a lockfile descriptor such as `@scope/pkg@^1.0.0` or `lodash@npm:^4.17.21`."""
    s = spec.strip().strip("\"'").lstrip("/")
    if not s:
        return None
    if s.startswith("@"):
        slash = s.find("/")
        if slash == -1:
            return None
        at_idx = s.find("@", slash + 1)
        return s[:at_idx] if at_idx != -1 else s
    at_idx = s.find("@")
    return s[:at_idx] if at_idx != -1 else s


def _parse_yarn_lock(text: str) -> list[tuple[str, str]]:
    """Parse Yarn Classic (v1) and Yarn Berry (v2+) yarn.lock entries into `(pkg_name, version)`."""
    results: list[tuple[str, str]] = []
    cur_names: list[str] = []
    cur_version: str | None = None

    def _flush() -> None:
        nonlocal cur_names, cur_version
        if cur_names:
            ver = cur_version or "unknown"
            for name in dict.fromkeys(cur_names):
                results.append((name, ver))
        cur_names = []
        cur_version = None

    for raw_line in text.splitlines():
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            if not raw_line.strip():
                _flush()
            continue
        if not raw_line[0].isspace():
            _flush()
            header = raw_line.strip()
            if not header.endswith(":") or header.startswith("__metadata"):
                continue
            header_body = header[:-1]
            # Split comma-separated descriptors cleanly
            descriptors = [d.strip() for d in header_body.split(",") if d.strip()]
            names: list[str] = []
            for desc in descriptors:
                pname = _extract_pkg_name_from_spec(desc)
                if pname and pname not in {"__metadata"}:
                    names.append(pname)
            cur_names = names
        elif cur_names:
            stripped = raw_line.strip()
            m = re.match(r'^version(?:\s*:\s*|\s+)["\']?([^"\'\s]+)["\']?', stripped)
            if m:
                cur_version = m.group(1).strip()
    _flush()
    return results


def _parse_pnpm_lock(text: str) -> list[tuple[str, str]]:
    """Parse pnpm-lock.yaml (v5/v6/v9) entries into `(pkg_name, version)` using stdlib only."""
    results: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    in_section: str | None = None
    section_indent = -1
    in_dep_block = False
    dep_indent = -1
    cur_dep_name: str | None = None
    cur_dep_ver: str | None = None
    cur_dep_spec: str | None = None

    def _add(name: str | None, ver: str | None) -> None:
        if not name:
            return
        clean_ver = re.split(r"[\(_]", (ver or "*").strip(), maxsplit=1)[0] or "*"
        if (name, clean_ver) not in seen:
            seen.add((name, clean_ver))
            results.append((name, clean_ver))

    def _flush_dep() -> None:
        nonlocal cur_dep_name, cur_dep_ver, cur_dep_spec
        if cur_dep_name:
            _add(cur_dep_name, cur_dep_ver or cur_dep_spec or "*")
        cur_dep_name = None
        cur_dep_ver = None
        cur_dep_spec = None

    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))

        if indent == 0:
            _flush_dep()
            in_dep_block = False
            if stripped.startswith(("packages:", "snapshots:")):
                in_section = stripped.split(":", 1)[0]
                section_indent = indent
            elif stripped.startswith(("dependencies:", "devDependencies:", "optionalDependencies:")):
                in_section = "deps"
                section_indent = indent
            elif stripped.startswith("importers:"):
                in_section = "importers"
                section_indent = indent
            else:
                in_section = None
            continue

        if in_section in ("packages", "snapshots") and indent == section_indent + 2 and stripped.endswith(":"):
            key = stripped[:-1].strip().strip("\"'").lstrip("/")
            name: str | None = None
            ver = "unknown"
            if key.startswith("@"):
                slash = key.find("/")
                if slash != -1:
                    rest = key[slash + 1 :]
                    if "@" in rest:
                        p_sub, ver = rest.split("@", 1)
                        name = f"{key[:slash]}/{p_sub}"
                    elif "/" in rest:
                        p_sub, ver = rest.split("/", 1)
                        name = f"{key[:slash]}/{p_sub}"
            else:
                if "@" in key:
                    name, ver = key.split("@", 1)
                elif "/" in key:
                    name, ver = key.split("/", 1)
            _add(name, ver)
        elif in_section in ("deps", "importers"):
            if stripped in ("dependencies:", "devDependencies:", "optionalDependencies:"):
                _flush_dep()
                in_dep_block = True
                dep_indent = indent
                continue
            if in_section == "deps" and indent == section_indent + 2 and not in_dep_block:
                in_dep_block = True
                dep_indent = section_indent
            if in_dep_block:
                if indent <= dep_indent:
                    _flush_dep()
                    in_dep_block = False
                    continue
                if indent == dep_indent + 2 and ":" in stripped:
                    _flush_dep()
                    k, v = stripped.split(":", 1)
                    dep_k = k.strip().strip("\"'")
                    dep_v = v.strip().strip("\"'")
                    if dep_v:
                        _add(dep_k, dep_v)
                    else:
                        cur_dep_name = dep_k
                elif cur_dep_name and stripped.startswith("version:"):
                    cur_dep_ver = stripped.split(":", 1)[1].strip().strip("\"'")
                elif cur_dep_name and stripped.startswith("specifier:"):
                    cur_dep_spec = stripped.split(":", 1)[1].strip().strip("\"'")

    _flush_dep()
    return results


def scan_node(root: Path, files: list[Path]) -> list[dict[str, Any]]:
    components: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str, str]] = set()
    dirs_with_pkg_lock: set[Path] = {f.parent for f in files if f.name == "package-lock.json"}

    for fpath in files:
        if fpath.name == "package-lock.json":
            rel = _rel_posix(fpath, root)
            try:
                lock_data = json.loads(fpath.read_text(encoding="utf-8", errors="replace"))
            except json.JSONDecodeError:
                continue

            packages = lock_data.get("packages")
            if isinstance(packages, dict):
                for pkg_path, entry in sorted(packages.items()):
                    if not isinstance(entry, dict):
                        continue
                    if pkg_path == "":
                        name = str(entry.get("name") or lock_data.get("name") or "root")
                    else:
                        name = str(entry.get("name") or pkg_path.split("node_modules/")[-1])
                    version = str(entry.get("version") or "unknown")
                    raw_lic = _extract_node_license(entry)
                    if raw_lic == "UNKNOWN" and pkg_path:
                        nm_pkg = fpath.parent / pkg_path / "package.json"
                        if nm_pkg.is_file():
                            try:
                                raw_lic = _extract_node_license(
                                    json.loads(nm_pkg.read_text(encoding="utf-8", errors="replace"))
                                )
                            except json.JSONDecodeError:
                                pass
                    key = (name, version, rel)
                    if key not in seen_keys:
                        seen_keys.add(key)
                        components.append(_make_component("node", name, version, raw_lic, rel))

            # Lockfile v1 recursive dependencies
            def _walk_v1(deps_obj: Any) -> None:
                if not isinstance(deps_obj, dict):
                    return
                for dep_name, dep_val in sorted(deps_obj.items()):
                    if not isinstance(dep_val, dict):
                        continue
                    ver = str(dep_val.get("version") or "unknown")
                    raw_lic = _extract_node_license(dep_val)
                    key = (dep_name, ver, rel)
                    if key not in seen_keys:
                        seen_keys.add(key)
                        components.append(_make_component("node", dep_name, ver, raw_lic, rel))
                    if "dependencies" in dep_val:
                        _walk_v1(dep_val["dependencies"])

            if not packages and isinstance(lock_data.get("dependencies"), dict):
                _walk_v1(lock_data["dependencies"])

        elif fpath.name == "yarn.lock":
            rel = _rel_posix(fpath, root)
            text = fpath.read_text(encoding="utf-8", errors="replace")
            for dep_name, dep_ver in _parse_yarn_lock(text):
                key = (dep_name, dep_ver, rel)
                if key not in seen_keys:
                    seen_keys.add(key)
                    raw_lic = _lookup_node_modules_license(fpath.parent, dep_name)
                    components.append(_make_component("node", dep_name, dep_ver, raw_lic, rel))

        elif fpath.name == "pnpm-lock.yaml":
            rel = _rel_posix(fpath, root)
            text = fpath.read_text(encoding="utf-8", errors="replace")
            for dep_name, dep_ver in _parse_pnpm_lock(text):
                key = (dep_name, dep_ver, rel)
                if key not in seen_keys:
                    seen_keys.add(key)
                    raw_lic = _lookup_node_modules_license(fpath.parent, dep_name)
                    components.append(_make_component("node", dep_name, dep_ver, raw_lic, rel))

        elif fpath.name == "package.json":
            rel = _rel_posix(fpath, root)
            try:
                pkg_data = json.loads(fpath.read_text(encoding="utf-8", errors="replace"))
            except json.JSONDecodeError:
                continue
            if not isinstance(pkg_data, dict):
                continue
            name = str(pkg_data.get("name") or fpath.parent.name)
            version = str(pkg_data.get("version") or "0.0.0")
            raw_lic = _extract_node_license(pkg_data)
            key = (name, version, rel)
            if key not in seen_keys:
                seen_keys.add(key)
                components.append(_make_component("node", name, version, raw_lic, rel))

            # Parse dependencies/devDependencies from package.json when package-lock.json is absent
            if fpath.parent not in dirs_with_pkg_lock:
                for dep_field in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
                    dep_map = pkg_data.get(dep_field)
                    if not isinstance(dep_map, dict):
                        continue
                    for dep_name, dep_spec in sorted(dep_map.items()):
                        dep_ver = str(dep_spec or "*").strip()
                        dkey = (dep_name, dep_ver, rel)
                        if dkey not in seen_keys:
                            seen_keys.add(dkey)
                            dep_lic = _lookup_node_modules_license(fpath.parent, dep_name)
                            components.append(_make_component("node", dep_name, dep_ver, dep_lic, rel))

    return components


def scan_go(root: Path, files: list[Path]) -> list[dict[str, Any]]:
    components: list[dict[str, Any]] = []
    for fpath in files:
        if fpath.name != "go.mod":
            continue
        rel = _rel_posix(fpath, root)
        mod_dir = fpath.parent
        vendor_dir = mod_dir / "vendor"
        in_require_block = False

        for raw_line in fpath.read_text(encoding="utf-8", errors="replace").splitlines():
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("//"):
                continue

            inline_match = INLINE_LICENSE_COMMENT_RE.search(stripped)
            inline_lic = inline_match.group(1).strip() if inline_match else None
            code = stripped.split("//", 1)[0].strip()

            if code.startswith("require (") or code == "require(":
                in_require_block = True
                continue
            if in_require_block and code == ")":
                in_require_block = False
                continue

            req_entry: str | None = None
            if in_require_block:
                req_entry = code
            elif code.startswith("require "):
                req_entry = code[len("require ") :].strip()

            if req_entry:
                parts = req_entry.split()
                if len(parts) >= 2:
                    mod_path, mod_ver = parts[0], parts[1]
                    raw_lic = inline_lic
                    if not raw_lic and vendor_dir.is_dir():
                        raw_lic = _detect_license_in_dir(vendor_dir / mod_path)
                    if not raw_lic:
                        raw_lic = "UNKNOWN"
                    components.append(_make_component("go", mod_path, mod_ver, raw_lic, rel))

    return components


def scan_rust(root: Path, files: list[Path]) -> list[dict[str, Any]]:
    components: list[dict[str, Any]] = []
    workspace_licenses: dict[Path, str] = {}
    crate_license_map: dict[tuple[str, str], str] = {}

    # Pass 1: collect workspace licenses
    for fpath in files:
        if fpath.name != "Cargo.toml":
            continue
        try:
            data = tomllib.loads(fpath.read_text(encoding="utf-8", errors="replace"))
        except tomllib.TOMLDecodeError:
            continue
        ws_pkg = data.get("workspace", {}).get("package", {})
        if isinstance(ws_pkg, dict) and isinstance(ws_pkg.get("license"), str):
            workspace_licenses[fpath.parent] = ws_pkg["license"].strip()

    # Pass 2: scan Cargo.toml packages
    for fpath in files:
        if fpath.name != "Cargo.toml":
            continue
        rel = _rel_posix(fpath, root)
        try:
            data = tomllib.loads(fpath.read_text(encoding="utf-8", errors="replace"))
        except tomllib.TOMLDecodeError:
            continue
        pkg = data.get("package")
        if not isinstance(pkg, dict) or not pkg.get("name"):
            continue
        name = str(pkg["name"])
        version = str(pkg.get("version", "0.0.0"))
        lic_val = pkg.get("license")
        raw_lic = "UNKNOWN"
        if isinstance(lic_val, str) and lic_val.strip():
            raw_lic = lic_val.strip()
        elif isinstance(lic_val, dict) and lic_val.get("workspace") is True:
            for parent in [fpath.parent, *fpath.parent.parents]:
                if parent in workspace_licenses:
                    raw_lic = workspace_licenses[parent]
                    break
        elif isinstance(pkg.get("license-file"), str):
            lf = fpath.parent / pkg["license-file"]
            if lf.is_file():
                raw_lic = classify_license_text(lf.read_text(encoding="utf-8", errors="replace"))

        crate_license_map[(name, version)] = raw_lic
        components.append(_make_component("rust", name, version, raw_lic, rel))

        # Parse Cargo.toml dependency tables when Cargo.lock is absent in this directory
        if not (fpath.parent / "Cargo.lock").is_file():
            for dep_sec in ("dependencies", "dev-dependencies", "build-dependencies"):
                deps_tbl = data.get(dep_sec)
                if not isinstance(deps_tbl, dict):
                    continue
                for dep_name, dep_val in sorted(deps_tbl.items()):
                    dep_ver = "*"
                    if isinstance(dep_val, str):
                        dep_ver = dep_val.strip() or "*"
                    elif isinstance(dep_val, dict):
                        dep_ver = str(dep_val.get("version") or "*")
                        if isinstance(dep_val.get("package"), str) and dep_val["package"].strip():
                            dep_name = dep_val["package"].strip()
                    components.append(_make_component("rust", dep_name, dep_ver, "UNKNOWN", rel))

    # Pass 3: scan Cargo.lock
    for fpath in files:
        if fpath.name != "Cargo.lock":
            continue
        rel = _rel_posix(fpath, root)
        vendor_dir = fpath.parent / "vendor"
        try:
            lock_data = tomllib.loads(fpath.read_text(encoding="utf-8", errors="replace"))
        except tomllib.TOMLDecodeError:
            continue
        pkgs = lock_data.get("package")
        if not isinstance(pkgs, list):
            continue
        for entry in pkgs:
            if not isinstance(entry, dict) or not entry.get("name"):
                continue
            name = str(entry["name"])
            version = str(entry.get("version", "unknown"))
            raw_lic = entry.get("license")
            if not isinstance(raw_lic, str) or not raw_lic.strip():
                raw_lic = crate_license_map.get((name, version))
            if not raw_lic and vendor_dir.is_dir():
                for cand_dir in (vendor_dir / f"{name}-{version}", vendor_dir / name):
                    ct = cand_dir / "Cargo.toml"
                    if ct.is_file():
                        try:
                            cdata = tomllib.loads(ct.read_text(encoding="utf-8", errors="replace"))
                            clic = cdata.get("package", {}).get("license")
                            if isinstance(clic, str) and clic.strip():
                                raw_lic = clic.strip()
                                break
                        except tomllib.TOMLDecodeError:
                            pass
                    detected = _detect_license_in_dir(cand_dir)
                    if detected:
                        raw_lic = detected
                        break
            if not raw_lic:
                raw_lic = "UNKNOWN"
            components.append(_make_component("rust", name, version, raw_lic, rel))

    return components


def scan_nuget(root: Path, files: list[Path]) -> list[dict[str, Any]]:
    """Scan .NET/NuGet project files (*.csproj/*.fsproj/*.vbproj, Directory.Packages.props) and packages.lock.json."""
    components: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str, str]] = set()
    pkg_ref_re = re.compile(
        r"<Package(?:Reference|Version)\b[^>]*\b(?:Include|Update)\s*=\s*[\"']([^\"']+)[\"'][^>]*>",
        re.I,
    )
    ver_attr_re = re.compile(r"\bVersion\s*=\s*[\"']([^\"']+)[\"']", re.I)

    for fpath in files:
        low_name = fpath.name.lower()
        if fpath.suffix.lower() in (".csproj", ".fsproj", ".vbproj") or low_name == "directory.packages.props":
            rel = _rel_posix(fpath, root)
            text = fpath.read_text(encoding="utf-8", errors="replace")
            found_any = False
            try:
                xml_root = ET.fromstring(text)
                for elem in xml_root.iter():
                    tag = elem.tag.split("}", 1)[-1]
                    if tag not in ("PackageReference", "PackageVersion"):
                        continue
                    pkg_id = (elem.attrib.get("Include") or elem.attrib.get("Update") or "").strip()
                    if not pkg_id:
                        continue
                    ver = (elem.attrib.get("Version") or "").strip()
                    if not ver:
                        for child in elem:
                            if child.tag.split("}", 1)[-1] == "Version" and child.text:
                                ver = child.text.strip()
                                break
                    ver = ver or "*"
                    found_any = True
                    key = (pkg_id.lower(), ver, rel)
                    if key not in seen_keys:
                        seen_keys.add(key)
                        components.append(_make_component("nuget", pkg_id, ver, "UNKNOWN", rel))
            except ET.ParseError:
                pass
            if not found_any:
                for m in pkg_ref_re.finditer(text):
                    pkg_id = m.group(1).strip()
                    vm = ver_attr_re.search(m.group(0))
                    ver = vm.group(1).strip() if vm else "*"
                    key = (pkg_id.lower(), ver, rel)
                    if key not in seen_keys:
                        seen_keys.add(key)
                        components.append(_make_component("nuget", pkg_id, ver, "UNKNOWN", rel))

        elif low_name == "packages.lock.json":
            rel = _rel_posix(fpath, root)
            try:
                lock_data = json.loads(fpath.read_text(encoding="utf-8", errors="replace"))
            except json.JSONDecodeError:
                continue
            deps = lock_data.get("dependencies") if isinstance(lock_data, dict) else None
            if isinstance(deps, dict):
                for _tfm, pkg_map in sorted(deps.items()):
                    if not isinstance(pkg_map, dict):
                        continue
                    for pkg_id, meta in sorted(pkg_map.items()):
                        ver = "unknown"
                        if isinstance(meta, dict):
                            ver = str(meta.get("resolved") or meta.get("requested") or "unknown")
                        key = (pkg_id.lower(), ver, rel)
                        if key not in seen_keys:
                            seen_keys.add(key)
                            components.append(_make_component("nuget", pkg_id, ver, "UNKNOWN", rel))

    return components


def _swift_identity_from_url(url: str) -> str:
    cleaned = url.strip().rstrip("/")
    slug = cleaned.rsplit("/", 1)[-1]
    if slug.lower().endswith(".git"):
        slug = slug[:-4]
    return slug or cleaned


def scan_swiftpm(root: Path, files: list[Path]) -> list[dict[str, Any]]:
    """Scan SwiftPM Package.resolved (v1/v2/v3) and Package.swift remote package dependencies."""
    components: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str, str]] = set()
    package_call_re = re.compile(r"\.package\s*\(([^)]*)\)", re.S)
    url_re = re.compile(r"\burl\s*:\s*\"([^\"]+)\"")
    name_re = re.compile(r"\bname\s*:\s*\"([^\"]+)\"")
    ver_re = re.compile(r"(?:from|exact)\s*:\s*\"([^\"]+)\"")

    for fpath in files:
        if fpath.name == "Package.resolved":
            rel = _rel_posix(fpath, root)
            try:
                data = json.loads(fpath.read_text(encoding="utf-8", errors="replace"))
            except json.JSONDecodeError:
                continue
            if not isinstance(data, dict):
                continue
            pins = data.get("pins")
            if not isinstance(pins, list) and isinstance(data.get("object"), dict):
                pins = data["object"].get("pins")
            if not isinstance(pins, list):
                continue
            for pin in pins:
                if not isinstance(pin, dict):
                    continue
                location = str(pin.get("location") or pin.get("repositoryURL") or "").strip()
                identity = str(pin.get("identity") or pin.get("package") or "").strip()
                if not identity and location:
                    identity = _swift_identity_from_url(location)
                if not identity:
                    continue
                state = pin.get("state") if isinstance(pin.get("state"), dict) else {}
                ver = str(state.get("version") or state.get("branch") or (str(state.get("revision") or "")[:12]) or "unknown")
                key = (identity.lower(), ver, rel)
                if key not in seen_keys:
                    seen_keys.add(key)
                    components.append(_make_component("swiftpm", identity, ver, "UNKNOWN", rel))

        elif fpath.name == "Package.swift":
            rel = _rel_posix(fpath, root)
            text = fpath.read_text(encoding="utf-8", errors="replace")
            for m in package_call_re.finditer(text):
                body = m.group(1)
                um = url_re.search(body)
                if not um:
                    continue
                url = um.group(1).strip()
                nm = name_re.search(body)
                identity = nm.group(1).strip() if nm else _swift_identity_from_url(url)
                vm = ver_re.search(body)
                ver = vm.group(1).strip() if vm else "*"
                key = (identity.lower(), ver, rel)
                if key not in seen_keys:
                    seen_keys.add(key)
                    components.append(_make_component("swiftpm", identity, ver, "UNKNOWN", rel))

    return components


def scan_repo_license_files(root: Path, files: list[Path]) -> list[dict[str, Any]]:
    components: list[dict[str, Any]] = []
    root_resolved = root.resolve()
    for fpath in files:
        up = fpath.name.upper()
        if "PROVENANCE" in up:
            continue
        if not up.startswith(("LICENSE", "LICENCE", "COPYING")):
            continue
        is_root = fpath.parent == root_resolved
        rel = _rel_posix(fpath, root)
        rel_parts_low = [p.lower() for p in PurePosixPath(rel).parts[:-1]]
        is_vendored = any(seg in VENDORED_LICENSE_DIRS for seg in rel_parts_low)
        if not is_root and not is_vendored:
            continue
        text = fpath.read_text(encoding="utf-8", errors="replace")
        detected = classify_license_text(text)
        if detected != "UNKNOWN":
            comp_name = fpath.name if is_root else f"{fpath.parent.name}/{fpath.name}"
            comp_ver = "root" if is_root else "vendored"
            components.append(
                _make_component("repository", comp_name, comp_ver, detected, rel)
            )
    return components


def _is_test_path(rel_posix: str) -> bool:
    parts = [p.lower() for p in rel_posix.split("/")]
    if any(seg in TEST_DIR_NAMES for seg in parts[:-1]):
        return True
    fname = parts[-1] if parts else ""
    return bool(TEST_FILENAME_RE.match(fname))


def _is_synthetic_path(rel_posix: str, extra_synthetic_patterns: Iterable[str]) -> bool:
    parts = [p.lower() for p in rel_posix.split("/")]
    for seg in parts[:-1]:
        if seg in DEFAULT_SYNTHETIC_DIR_NAMES:
            return True
    fname = parts[-1] if parts else ""
    if any(tok in fname for tok in DEFAULT_SYNTHETIC_FILE_TOKENS):
        return True
    for pat in extra_synthetic_patterns:
        norm = pat.strip().lstrip("./").rstrip("/")
        if not norm:
            continue
        if fnmatch.fnmatch(rel_posix, norm) or fnmatch.fnmatch(rel_posix, f"{norm}/*"):
            return True
        if "/" not in norm and norm.lower() in parts:
            return True
    return False


def _is_binary_file(fpath: Path) -> bool:
    try:
        with fpath.open("rb") as fh:
            chunk = fh.read(8192)
        return b"\x00" in chunk
    except OSError:
        return True


def scan_secrets_and_pii(
    root: Path,
    files: list[Path],
    skip_paths: set[Path],
    extra_synthetic_patterns: Iterable[str] = (),
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Return `(findings, suppressed_synthetic_pii)`."""
    findings: list[dict[str, Any]] = []
    suppressed: list[dict[str, Any]] = []

    for fpath in files:
        if fpath.resolve() in skip_paths:
            continue
        try:
            if fpath.stat().st_size > 5 * 1024 * 1024:
                continue
        except OSError:
            continue
        if _is_binary_file(fpath):
            continue

        rel = _rel_posix(fpath, root)
        in_synthetic = _is_synthetic_path(rel, extra_synthetic_patterns)
        in_test = _is_test_path(rel)
        in_vendor = "vendor" in PurePosixPath(rel).parts
        text = fpath.read_text(encoding="utf-8", errors="replace")

        for lineno, line in enumerate(text.splitlines(), start=1):
            # 1. Secret patterns (always flagged)
            for rule_name, pattern in SECRET_PATTERNS:
                for match in pattern.finditer(line):
                    findings.append(
                        {
                            "severity": "CRITICAL",
                            "kind": "secret",
                            "rule": rule_name,
                            "file": rel,
                            "line": lineno,
                            "redacted_match": redact_match(match.group(0)),
                        }
                    )

            # 2. Real CN mobile phone numbers
            for match in CN_PHONE_RE.finditer(line):
                phone11 = match.group(1)
                if is_placeholder_cn_phone(phone11):
                    continue
                entry = {
                    "severity": "HIGH",
                    "kind": "pii",
                    "rule": "cn_mobile_phone",
                    "file": rel,
                    "line": lineno,
                    "redacted_match": redact_match(phone11),
                }
                if in_synthetic or in_vendor or in_test:
                    suppressed.append(entry)
                else:
                    findings.append(entry)

            # 3. Checksum-valid CN 18-digit Resident ID numbers
            for match in CN_ID_RE.finditer(line):
                cid = match.group(1)
                if not is_valid_cn_resident_id(cid):
                    continue
                entry = {
                    "severity": "HIGH",
                    "kind": "pii",
                    "rule": "cn_resident_id",
                    "file": rel,
                    "line": lineno,
                    "redacted_match": redact_match(cid),
                }
                if in_synthetic:
                    suppressed.append(entry)
                else:
                    findings.append(entry)

    return findings, suppressed


def format_compliance_report(inventory: dict[str, Any]) -> str:
    lines: list[str] = [
        "HARBOR COMPLIANCE SCAN REPORT",
        "=============================",
        f"Target: {inventory['target']}",
        f"Status: {inventory['status']}",
        f"Components Scanned: {inventory['summary']['total_components']}",
        f"Blocked License Violations: {inventory['summary']['blocked_license_count']}",
        f"Weak Copyleft Warnings: {inventory['summary']['weak_copyleft_count']}",
        f"Unknown / Unresolved Licenses: {inventory['summary']['unknown_license_count']}",
        f"Secret / PII Findings: {inventory['summary']['secret_pii_finding_count']}",
        f"Suppressed Synthetic PII Matches: {inventory['summary']['suppressed_synthetic_pii_count']}",
        "",
        "[License Violations]",
    ]
    violations = inventory["license_violations"]
    if not violations:
        lines.append("  None")
    else:
        for v in violations:
            lines.append(
                f"  FAIL [{v['ecosystem']}] {v['name']}@{v['version']} "
                f"spdx={v['spdx']} category={v['category']} ({v['source_file']})"
            )

    lines.append("")
    lines.append("[Secret & PII Findings]")
    findings = inventory["secret_pii_findings"]
    if not findings:
        lines.append("  None")
    else:
        for f in findings:
            lines.append(
                f"  FAIL [{f['severity']}/{f['kind']}] {f['rule']} at "
                f"{f['file']}:{f['line']} match={f['redacted_match']}"
            )

    lines.append("")
    lines.append("[Ecosystem Summary]")
    for eco, count in sorted(inventory["summary"]["ecosystems"].items()):
        lines.append(f"  {eco}: {count}")

    lines.append("")
    return "\n".join(lines)


def run_compliance_scan(
    target: Path,
    spdx_out: Path | None = None,
    report_out: Path | None = None,
    extra_venvs: list[Path] | None = None,
    synthetic_dirs: list[str] | None = None,
    strict_unknown: bool = False,
    fail_on_weak_copyleft: bool = False,
) -> dict[str, Any]:
    root = target.resolve()
    spdx_path = (spdx_out if spdx_out is not None else root / "audit" / "spdx_inventory.json").resolve()
    report_path = (report_out if report_out is not None else root / "compliance_scan.txt").resolve()

    files = _iter_repo_files(root)
    components: list[dict[str, Any]] = []
    components.extend(scan_python(root, files, extra_venvs or []))
    components.extend(scan_node(root, files))
    components.extend(scan_go(root, files))
    components.extend(scan_rust(root, files))
    components.extend(scan_nuget(root, files))
    components.extend(scan_swiftpm(root, files))
    components.extend(scan_repo_license_files(root, files))
    components.sort(key=lambda c: (c["ecosystem"], c["name"].lower(), c["version"], c["source_file"]))

    license_violations: list[dict[str, Any]] = []
    weak_copyleft: list[dict[str, Any]] = []
    unknown_licenses: list[dict[str, Any]] = []
    ecosystem_counts: dict[str, int] = {}

    for comp in components:
        eco = comp["ecosystem"]
        ecosystem_counts[eco] = ecosystem_counts.get(eco, 0) + 1
        cat = comp["category"]
        if cat == "blocked_copyleft":
            license_violations.append(comp)
        elif cat == "weak_copyleft":
            weak_copyleft.append(comp)
            if fail_on_weak_copyleft:
                license_violations.append(comp)
        elif cat == "unknown":
            unknown_licenses.append(comp)
            if strict_unknown:
                license_violations.append(comp)

    manifest_skip = {
        (root / rel).resolve()
        for rel in (
            "audit/SHA256SUMS",
            "verification/SHA256SUMS",
            "checks/SHA256SUMS",
            "checks/checksums.sha256",
            "reports/SHA256SUMS",
            "eval_logs/SHA256SUMS",
            "qa_artifacts/checksums.sha256",
            "qa_artifacts/SHA256SUMS",
            "SHA256SUMS",
        )
    }
    skip_paths = {spdx_path, report_path} | manifest_skip
    findings, suppressed = scan_secrets_and_pii(
        root,
        files,
        skip_paths=skip_paths,
        extra_synthetic_patterns=synthetic_dirs or [],
    )

    passed = len(license_violations) == 0 and len(findings) == 0
    inventory: dict[str, Any] = {
        "schema_version": "1.0",
        "target": str(root),
        "status": "PASS" if passed else "FAIL",
        "policy": {
            "blocked_licenses": ["GPL", "AGPL", "SSPL", "unknown_copyleft", "proprietary"],
            "strict_unknown": strict_unknown,
            "fail_on_weak_copyleft": fail_on_weak_copyleft,
        },
        "summary": {
            "total_components": len(components),
            "ecosystems": dict(sorted(ecosystem_counts.items())),
            "blocked_license_count": len(license_violations),
            "weak_copyleft_count": len(weak_copyleft),
            "unknown_license_count": len(unknown_licenses),
            "secret_pii_finding_count": len(findings),
            "suppressed_synthetic_pii_count": len(suppressed),
        },
        "components": components,
        "license_violations": license_violations,
        "weak_copyleft_warnings": weak_copyleft,
        "secret_pii_findings": findings,
        "suppressed_synthetic_pii": suppressed,
    }

    spdx_path.parent.mkdir(parents=True, exist_ok=True)
    spdx_path.write_text(json.dumps(inventory, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(format_compliance_report(inventory), encoding="utf-8")

    return inventory


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Scan polyglot dependencies for SPDX compliance and scan repo for secrets/PII."
    )
    parser.add_argument(
        "target",
        nargs="?",
        default=".",
        help="Target repository directory (default: current directory).",
    )
    parser.add_argument(
        "--spdx-out",
        default=None,
        help="Output path for SPDX inventory JSON (default: <target>/audit/spdx_inventory.json).",
    )
    parser.add_argument(
        "--report-out",
        default=None,
        help="Output path for compliance text report (default: <target>/compliance_scan.txt).",
    )
    parser.add_argument(
        "--venv",
        action="append",
        default=[],
        help="Additional Python virtualenv path(s) to inspect for dist-info metadata.",
    )
    parser.add_argument(
        "--synthetic-dir",
        action="append",
        default=[],
        help="Additional relative directory or glob pattern treated as synthetic fixture path for PII.",
    )
    parser.add_argument(
        "--strict-unknown",
        action="store_true",
        help="Fail with exit code 1 if any dependency has an UNKNOWN/UNRESOLVED license.",
    )
    parser.add_argument(
        "--fail-on-weak-copyleft",
        action="store_true",
        help="Fail with exit code 1 on weak copyleft licenses (LGPL, MPL, EPL).",
    )
    parser.add_argument(
        "--json-stdout",
        action="store_true",
        help="Print full JSON inventory to stdout instead of compliance summary text.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    target = Path(args.target)
    if not target.is_dir():
        sys.stderr.write(f"error: target is not a directory: {target}\n")
        return 1

    inventory = run_compliance_scan(
        target=target,
        spdx_out=Path(args.spdx_out) if args.spdx_out else None,
        report_out=Path(args.report_out) if args.report_out else None,
        extra_venvs=[Path(v) for v in args.venv],
        synthetic_dirs=args.synthetic_dir,
        strict_unknown=args.strict_unknown,
        fail_on_weak_copyleft=args.fail_on_weak_copyleft,
    )

    if args.json_stdout:
        sys.stdout.write(json.dumps(inventory, indent=2, sort_keys=True) + "\n")
    else:
        sys.stdout.write(format_compliance_report(inventory))

    return 0 if inventory["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
