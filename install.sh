#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
umask 077
if [[ $EUID == 0 ]]; then echo 'Run as your regular Ubuntu user.' >&2; exit 1; fi
if [[ ! -x .venv/bin/python ]]; then python3 -m venv .venv; fi
.venv/bin/python -m pip install --disable-pip-version-check --only-binary=:all: -r requirements.txt
.venv/bin/python -m pip check
.venv/bin/python -B deploy.py
systemctl --user daemon-reload
echo 'Units installed. Starting and enabling services is a separate action.'
