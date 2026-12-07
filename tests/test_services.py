import asyncio
import os

from watchtower.platforms import Sensor, serve_sensor
from watchtower.validation import mock_server


async def test_real_metadata_sensor_protocol_and_cleanup(state):
    path = state / "s.sock"
    task = asyncio.create_task(serve_sensor(path, 10, os.getuid()))
    try:
        for _ in range(100):
            if path.exists():
                break
            await asyncio.sleep(0.01)
        sensor = Sensor(path, 10)
        await sensor.refresh()
        assert sensor.issue in {None, "socket_access_denied", "socket_snapshot_limit"}
        assert path.stat().st_mode & 0o777 == 0o600
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
    assert not path.exists()


async def test_mock_never_claims_credentials_are_valid(state):
    from test_validation import request

    from watchtower.validation import Validator

    path = state / "v.sock"
    task = asyncio.create_task(mock_server(path))
    try:
        for _ in range(100):
            if path.exists():
                break
            await asyncio.sleep(0.01)
        result = await Validator(path, 1).validate(request())
        assert result.validity == "unverified"
        assert result.authorization == "unknown"
        assert result.reason == "mock_no_verification"
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
    assert not path.exists()
