#!/usr/bin/env bash
set -euo pipefail
# Convenience wrapper: from the fresh VM, calls the Python suite in this directory.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec python3 "$SCRIPT_DIR/run.py" "$@"
