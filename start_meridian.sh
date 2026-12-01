#!/usr/bin/env sh
# Meridian Secure Workspace for Raspberry Pi OS (Bookworm or later) and other Linux desktops.
# Finds the hub on the network, or becomes the hub. Options are passed on, e.g. --hub, --join, --kiosk.
# Add a menu and desktop shortcut once with:  ./start_meridian.sh --install-shortcut
set -eu
cd "$(dirname "$0")"

if ! command -v chromium-browser >/dev/null 2>&1 && ! command -v chromium >/dev/null 2>&1; then
    echo "Chromium is not installed; install it with: sudo apt install chromium-browser"
fi
if [ ! -x .venv/bin/python ]; then
    echo "First start: creating .venv and installing requirements (a few minutes on a Pi)..."
    python3 -m venv .venv
fi
if ! .venv/bin/python -c "import zeroconf, signxml" 2>/dev/null; then
    .venv/bin/python -m pip install -q -r requirements.txt
fi

exec .venv/bin/python Meridian_App.py "$@"
