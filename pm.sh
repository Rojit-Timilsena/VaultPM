#!/bin/bash
# pm.sh — wrapper for the Vault password manager
# Auto-creates a virtualenv on first run. No manual setup needed.

set -euo pipefail

VENV="$HOME/.pm/venv"
PYTHON="$VENV/bin/python3"
DIR="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"

# Safety: refuse to run from a world-writable directory.
# Extract the octal permissions and check whether the "other write" bit (02) is set.
_dir_mode="$(stat -c '%a' "$DIR" 2>/dev/null)"
if [ $(( 0${_dir_mode} & 02 )) -ne 0 ]; then
    echo "ERROR: '$DIR' is world-writable. Refusing to run." >&2
    exit 1
fi
unset _dir_mode

# Bootstrap: create venv and install deps if not already present
if [ ! -x "$PYTHON" ]; then
    echo "First run: setting up environment in $VENV ..."
    python3 -m venv "$VENV"
    "$VENV/bin/pip" install --quiet cryptography pyperclip
    echo "Done. Launching pm..."
    echo
fi

exec "$PYTHON" "$DIR/pm" "$@"
