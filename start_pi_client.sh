#!/usr/bin/env sh
# Terminal secure-chat client for Raspberry Pi OS. Needs only the `cryptography` package.
# Example:
#   ./start_pi_client.sh --hub 192.168.1.20 --pin "AB:CD:..." --email priya.raman@meridian-dynamics.example
#   ./start_pi_client.sh --hub 192.168.1.20 --cert hub.crt --partner --email lea.fischer@corvane-logistics.example
set -eu
cd "$(dirname "$0")"

if [ ! -x .venv-client/bin/python ]; then
    echo "Creating .venv-client (first run only)..."
    python3 -m venv .venv-client
    .venv-client/bin/python -m pip install -r requirements-client.txt
fi

exec .venv-client/bin/python Pi_Client.py "$@"
