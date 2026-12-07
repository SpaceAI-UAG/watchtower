import tempfile
from pathlib import Path

import pytest

from watchtower.config import Config


@pytest.fixture
def state():
    # Keep Unix-socket paths below macOS's 104-byte limit.
    with tempfile.TemporaryDirectory(prefix="wt-", dir="/tmp") as directory:
        yield Path(directory)


@pytest.fixture
def config(state):
    return Config(state_dir=state, sensor_interval=0.1, inspection_endpoints=["custom.test:443"])
