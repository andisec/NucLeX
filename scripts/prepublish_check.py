#!/usr/bin/env python3
"""Basic public-repository hygiene checks for NucLeX.

This is a guardrail, not a complete secret scanner or security audit.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REQUIRED = [
    "README.md",
    "LICENSE",
    "THIRD_PARTY_NOTICES.md",
    "SECURITY.md",
    "CONTRIBUTING.md",
    "CODE_OF_CONDUCT.md",
    "SUPPORT.md",
    "CITATION.cff",
    "DEPENDENCIES.md",
    ".gitignore",
]
SKIP_DIRS = {
    ".git", "__pycache__", ".venv", "venv", "env", "ENV",
    ".pytest_cache", ".mypy_cache", ".ruff_cache", "build", "dist",
}
SENSITIVE_NAMES = [
    re.compile(r"^\.env(?:\..*)?$", re.I),
    re.compile(r"^(?:id_rsa|id_ed25519|id_ecdsa|id_dsa)$", re.I),
    re.compile(r"^secrets?.*\.(?:ya?ml|json)$", re.I),
    re.compile(r"^(?:credentials?|token|auth).*\.(?:json|ya?ml|txt)$", re.I),
    re.compile(r"^(?:targets?|target-list|private-targets)\.txt$", re.I),
]
SENSITIVE_SUFFIXES = {
    ".sqlite", ".sqlite3", ".db", ".pem", ".key", ".p12", ".pfx",
    ".p7b", ".p7c", ".jks", ".keystore", ".har", ".pcap",
    ".der", ".csr", ".crt", ".cer", ".mobileprovision",
}
TEXT_SUFFIXES = {
    ".py", ".md", ".txt", ".json", ".jsonl", ".yaml", ".yml",
    ".toml", ".ini", ".cfg", ".sh", ".cff", ".html", ".xml", ".csv",
}
SECRET_PATTERNS = [
    ("private-key block", re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("GitHub token pattern", re.compile(rb"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("GitHub fine-grained token pattern", re.compile(rb"\bgithub_pat_[A-Za-z0-9_]{30,}\b")),
    ("AWS access key pattern", re.compile(rb"\bAKIA[0-9A-Z]{16}\b")),
    ("Slack token pattern", re.compile(rb"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("Google API key pattern", re.compile(rb"\bAIza[0-9A-Za-z_-]{30,}\b")),
    ("Stripe secret key pattern", re.compile(rb"\bsk_(?:live|test)_[0-9A-Za-z]{16,}\b")),
    ("OpenAI API key pattern", re.compile(rb"\bsk-[A-Za-z0-9_-]{30,}\b")),
    ("long bearer credential pattern", re.compile(rb"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{24,}")),
]


def iter_project_files():
    for path in ROOT.rglob("*"):
        if not path.is_file() or path.is_symlink():
            continue
        relative = path.relative_to(ROOT)
        if any(part in SKIP_DIRS for part in relative.parts):
            continue
        yield path


def main() -> int:
    failures: list[str] = []
    warnings: list[str] = []

    for relative in REQUIRED:
        if not (ROOT / relative).is_file():
            failures.append(f"Missing required repository file: {relative}")

    for path in iter_project_files():
        relative = path.relative_to(ROOT)
        name = path.name
        if any(pattern.search(name) for pattern in SENSITIVE_NAMES):
            failures.append(f"Potential sensitive filename: {relative}")
        if path.suffix.lower() in SENSITIVE_SUFFIXES:
            failures.append(f"Potential sensitive artifact: {relative}")

        if path.suffix.lower() in TEXT_SUFFIXES:
            try:
                data = path.read_bytes()
            except OSError as exc:
                failures.append(f"Cannot read {relative}: {exc}")
                continue
            if len(data) > 4_000_000:
                warnings.append(f"Skipped content scan for large file: {relative}")
                continue
            for label, pattern in SECRET_PATTERNS:
                if pattern.search(data):
                    failures.append(f"Potential {label} found in {relative}")

    qris = ROOT / "assets" / "donate_qris.png"
    if qris.exists():
        warnings.append(
            "assets/donate_qris.png is included and will be publicly downloadable "
            "in a public repository; confirm that this is intentional."
        )

    if failures:
        print("[FAIL] Publication checks found issues:")
        for item in failures:
            print(f"  - {item}")
        print("Remove or review these items before publishing.")
        return 1

    print("[PASS] Required publication files are present.")
    print("[PASS] No sensitive filename or known token pattern was detected.")
    for item in warnings:
        print(f"[REVIEW] {item}")
    print("[NOTE] This is a basic hygiene check, not a full secret scanner or security audit.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
