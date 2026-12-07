#!/bin/sh
# Runs ordinary tests in a Linux container. Does NOT prove host-wide eBPF capture.
set -eu
cd "$(dirname "$0")/.."
docker run --rm \
  --mount "type=bind,src=$PWD,dst=/workspace,readonly" \
  python:3.12-slim sh -ec '
    python -m pip install --quiet uv
    mkdir /tmp/watchtower
    cp -R /workspace/src /workspace/tests /workspace/pyproject.toml /workspace/uv.lock /workspace/README.md /tmp/watchtower/
    cd /tmp/watchtower
    uv sync --frozen
    uv run pytest -q
  '
