#!/usr/bin/env sh
# CUTOVER installer for macOS / Linux. Creates .venv in this folder; no root needed.
set -e
cd "$(dirname "$0")"
PY=$(command -v python3 || command -v python)
"$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3,10) else 1)' || { echo "Python 3.10+ required"; exit 1; }
"$PY" -m venv .venv
./.venv/bin/pip install --quiet --upgrade pip
./.venv/bin/pip install --quiet .
./.venv/bin/cutover --version
echo "Installed. Run:  ./.venv/bin/cutover serve     (web UI, this computer only)"
echo "            or:  ./.venv/bin/cutover demo --open"
