#!/bin/sh
set -eu
ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
python3 "$ROOT/scripts/check_release_metadata.py"
exec python3 "$ROOT/scripts/prepublish_check.py"
