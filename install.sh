#!/usr/bin/env bash
# DARK IBRAHIM PHISHING EMAIL HEADER ANALYZER v2.0.2 — installer
# Creates a virtual environment and installs the dependencies.
# On modern Kali/Debian, plain `pip install` is refused (PEP 668) —
# that is why this script uses a venv. Never use --break-system-packages.
set -e
cd "$(dirname "$0")"

if ! command -v python3 >/dev/null 2>&1; then
    echo "Python 3 is required (3.9 or newer)."
    exit 1
fi

python3 -m venv .venv
.venv/bin/pip install --upgrade pip
.venv/bin/pip install -r requirements.txt

echo ""
echo "Installed. Run the analyzer with:"
echo "  bash run.sh"
echo "or:"
echo "  .venv/bin/python main.py --sample-phish"
