#!/usr/bin/env bash
# The local web interface (Linux and macOS). Options: --port N, --out FOLDER, --no-browser
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
venv="$root/assess/.venv"

command -v python3 >/dev/null || { echo "Error: Python 3.9 or newer is required." >&2; exit 3; }
if ! "$venv/bin/python" -c 'import boto3, jinja2, docx, PIL, pyzipper' 2>/dev/null; then
    echo "Setting up Python packages in $venv ..."
    python3 -m venv "$venv"
    "$venv/bin/python" -m pip install --quiet -r "$root/assess/requirements.txt"
fi

PYTHONPATH="$root/assess" exec "$venv/bin/python" -m awsassess.gui "$@"
