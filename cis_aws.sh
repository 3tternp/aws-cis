#!/usr/bin/env bash
# CIS AWS Foundations Benchmark v7.0.0 checker (Linux and macOS).
# Runs the read-only checks in assess/. Options are passed on; see ./cis_aws.sh --help
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
venv="$root/assess/.venv"

command -v python3 >/dev/null || { echo "Error: Python 3.9 or newer is required." >&2; exit 3; }
if ! "$venv/bin/python" -c 'import boto3, jinja2, docx, PIL, pyzipper' 2>/dev/null; then
    echo "Setting up Python packages in $venv ..."
    python3 -m venv "$venv"
    "$venv/bin/python" -m pip install --quiet -r "$root/assess/requirements.txt"
fi

# reports go to the folder you run this from
PYTHONPATH="$root/assess" exec "$venv/bin/python" -m awsassess --cis "$@"
