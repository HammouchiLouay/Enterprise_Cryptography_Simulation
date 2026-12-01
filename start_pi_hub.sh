#!/usr/bin/env sh
# Run the Enterprise Simulator hub on Raspberry Pi OS (Bookworm or later), reachable on the LAN.
# PC browsers, Pi clients and the Android app all connect here with TLS 1.3.
set -eu
cd "$(dirname "$0")"

if [ ! -x .venv/bin/python ]; then
    echo "Creating .venv and installing the hub requirements (first run only)..."
    python3 -m venv .venv
    .venv/bin/python -m pip install --upgrade pip
    .venv/bin/python -m pip install -r requirements.txt
fi

.venv/bin/python Hub_Setup.py --out certs/lan
echo
echo "Fictive worker accounts (partner accounts sign in through the Corvane SAML IdP):"
.venv/bin/python Enterprise_App.py --show-accounts
echo
echo "Starting the hub on port 55443. Press Ctrl+C to stop."
exec .venv/bin/python Enterprise_App.py --host 0.0.0.0 --cert certs/lan/server.crt --key-file certs/lan/server.key
