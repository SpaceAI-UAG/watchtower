#!/bin/sh
# Redirect only pytest's PID, use throwaway test CAs, never real provider credentials.
# On macOS, the signed mitmproxy Network Extension may require OS approval.
set -eu
cd "$(dirname "$0")/.."
WATCHTOWER_CAPTURE_MODE=local uv run pytest -q tests/integration
