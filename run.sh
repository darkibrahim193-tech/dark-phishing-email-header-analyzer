#!/usr/bin/env bash
# DARK IBRAHIM PHISHING EMAIL HEADER ANALYZER v2.0.2
# Run the analyzer. Uses .venv/bin/python when a venv exists,
# otherwise the system python3 (needs: pip install -r requirements.txt).
set -e
cd "$(dirname "$0")"

if [ -x ".venv/bin/python" ]; then
    PY=".venv/bin/python"
else
    PY="python3"
fi

if ! "$PY" -c "import rich, pyfiglet" 2>/dev/null; then
    echo "Missing dependencies (rich, pyfiglet)."
    echo "Install them with:"
    echo "  bash install.sh"
    echo "or:"
    echo "  pip install -r requirements.txt"
    exit 1
fi

exec "$PY" main.py "$@"
