#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
limactl shell watchtower bash -lc '
  set -eu
  cd "$HOME/watchtower"
  sudo -n true
  WATCHTOWER_CAPTURE_MODE=local .venv/bin/python -m pytest -q -s tests/integration --tb=short
'
