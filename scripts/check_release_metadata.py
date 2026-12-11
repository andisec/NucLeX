#!/usr/bin/env python3
"""Check that the application, README, installer, changelog and CFF versions agree."""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CHECKS = {
    "nuclex.py": r'^APP_VERSION\s*=\s*[\"\']([^\"\']+)[\"\']',
    "README.md": r'^# NucLeX v([^\s]+)',
    "CITATION.cff": r'^version:\s*([^\s]+)',
    "install.sh": r'echo\s+[\"\']NucLeX v([^\s]+)',
    "CHANGELOG.md": r'^## v([^\s]+)',
}


def main() -> int:
    values: dict[str, str] = {}
    errors: list[str] = []
    for filename, pattern in CHECKS.items():
        path = ROOT / filename
        if not path.is_file():
            errors.append(f"Missing file: {filename}")
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        match = re.search(pattern, text, flags=re.MULTILINE)
        if not match:
            errors.append(f"Could not read version from: {filename}")
            continue
        values[filename] = match.group(1).rstrip(".,;:")

    unique = set(values.values())
    if len(unique) > 1:
        errors.append("Version mismatch: " + ", ".join(f"{k}={v}" for k, v in values.items()))

    if errors:
        print("[FAIL] Release metadata check:")
        for error in errors:
            print(f"  - {error}")
        return 1

    version = next(iter(unique), "unknown")
    print(f"[PASS] Release metadata agrees on v{version}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
