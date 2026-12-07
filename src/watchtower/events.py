"""Read complete JSONL records while the writer may still be appending a line."""

import json
from collections.abc import Iterator
from pathlib import Path


def read_events(path: Path) -> Iterator[dict]:
    with path.open() as stream:
        for line in stream:
            if not line.endswith("\n"):
                return
            yield json.loads(line)
