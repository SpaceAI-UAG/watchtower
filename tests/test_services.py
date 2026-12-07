import asyncio
import os
from unittest.mock import AsyncMock, Mock

import pytest
from mitmproxy.proxy.mode_servers import LocalRedirectorInstance

from watchtower.cli import _close_linux_redirector
from watchtower.platforms import Sensor, _sensor_socket_path, serve_sensor
from watchtower.validation import mock_server


async def test_native_shutdown_waits_for_cached_redirector(monkeypatch):
    redirector = Mock()
    waiting = asyncio.Event()
    finished = asyncio.Event()

    async def wait_closed():
        waiting.set()
        await finished.wait()

    redirector.wait_closed = AsyncMock(side_effect=wait_closed)
    monkeypatch.setattr(LocalRedirectorInstance, "_server", redirector)
    shutdown = asyncio.create_task(_close_linux_redirector())
    try:
        await asyncio.wait_for(waiting.wait(), 1)
        redirector.close.assert_called_once()
        assert LocalRedirectorInstance._server is redirector
        assert not shutdown.done()
    finally:
        finished.set()
        await shutdown
    redirector.wait_closed.assert_awaited_once()
    assert LocalRedirectorInstance._server is None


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


def test_root_sensor_refuses_socket_path_in_writable_directory(state):
    state.chmod(0o733)
    with pytest.raises(ValueError, match="sensor_path_not_controlled_by_root"):
        _sensor_socket_path(state / "sensor.sock", owner_uid=0, client_uid=65534)


async def test_sensor_checks_peer_uid_before_observing_sockets(state, monkeypatch):
    path = state / "s.sock"
    monkeypatch.setattr("watchtower.platforms._peer_uid", lambda sock: os.getuid() + 1)
    task = asyncio.create_task(serve_sensor(path, 10, os.getuid()))
    try:
        for _ in range(100):
            if path.exists():
                break
            await asyncio.sleep(0.01)
        sensor = Sensor(path, 10)
        await sensor.refresh()
        assert sensor.issue == "sensor_unavailable_or_invalid"
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)


async def test_sensor_survives_invalid_requests_and_concurrent_clients(state):
    path = state / "s.sock"
    task = asyncio.create_task(serve_sensor(path, 10, os.getuid()))
    try:
        for _ in range(100):
            if path.exists():
                break
            await asyncio.sleep(0.01)
        for payload in (b"not-json\n", b"[]\n", b"{}\n", b"x" * 2048 + b"\n"):
            reader, writer = await asyncio.open_unix_connection(path)
            try:
                writer.write(payload)
                await writer.drain()
                try:
                    assert await asyncio.wait_for(reader.read(), 1) == b""
                except ConnectionResetError:
                    pass
            finally:
                writer.close()

        clients = [Sensor(path, 10) for _ in range(16)]
        await asyncio.gather(*(client.refresh() for client in clients))
        assert all(
            client.issue in {None, "socket_access_denied", "socket_snapshot_limit"}
            for client in clients
        )
        assert not task.done()
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
    assert not path.exists()


async def test_sensor_refuses_existing_socket_path_without_changing_target(state):
    target = state / "keep.txt"
    target.write_text("unchanged")
    target.chmod(0o640)
    path = state / "s.sock"
    path.symlink_to(target)
    with pytest.raises(OSError):
        await serve_sensor(path, 10, os.getuid())
    assert path.is_symlink()
    assert target.read_text() == "unchanged"
    assert target.stat().st_mode & 0o777 == 0o640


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
