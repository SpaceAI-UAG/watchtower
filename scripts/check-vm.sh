#!/bin/sh
# A dedicated VM; no host directories are mounted.
set -eu
cd "$(dirname "$0")/.."
guest_dir="$(limactl shell watchtower printenv HOME)/watchtower"
limactl shell watchtower mkdir -p "$guest_dir"
limactl copy -r src native tests docs deploy scripts pyproject.toml uv.lock .python-version README.md watchtower.example.toml "watchtower:$guest_dir/"
limactl shell watchtower bash -lc '
  set -eu
  cd "$HOME/watchtower"
  if ! test -x "$HOME/.local/bin/uv"; then python3 scripts/bootstrap_uv.py; fi
  "$HOME/.local/bin/uv" sync --frozen --python /usr/bin/python3
  "$HOME/.local/bin/uv" run --python /usr/bin/python3 pytest -q
'
