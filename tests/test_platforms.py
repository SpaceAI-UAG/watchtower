import asyncio
import os
import sqlite3

import pytest

from watchtower.engine import Engine
from watchtower.events import read_events
from watchtower.models import ProcessInfo
from watchtower.platforms import Sensor, SocketRecord


@pytest.mark.parametrize("database_enabled", [False, True])
async def test_snapshot_larger_than_queue_is_persisted_without_drops(
    config, monkeypatch, database_enabled
):
    config.queue_size = 8
    config.sensor_interval = 0.1
    config.database_enabled = database_enabled
    engine = Engine(config)
    expected = {os.getpid() + 1000000 + index for index in range(32)}
    engine.sensor.records = [
        SocketRecord(
            ("127.0.0.1", 10000 + index),
            ("203.0.113.1", 443),
            "tcp",
            ProcessInfo(pid=pid, started_at=1, attribution="socket_snapshot"),
        )
        for index, pid in enumerate(sorted(expected))
    ]
    second_refresh = asyncio.Event()
    refreshes = 0

    async def refresh():
        nonlocal refreshes
        refreshes += 1
        if refreshes == 2:
            second_refresh.set()

    monkeypatch.setattr(engine.sensor, "refresh", refresh)
    await engine.start()
    try:
        # A second refresh proves the whole first snapshot has been submitted.
        await asyncio.wait_for(second_refresh.wait(), 3)
        await asyncio.wait_for(engine.queue.join(), 3)
    finally:
        await engine.close()
    rows = [r for r in read_events(config.event_file) if r["capture_source"] == "socket_snapshot"]
    assert {r["process"]["pid"] for r in rows} == expected
    assert len(rows) == 32
    assert engine.dropped == 0
    if database_enabled:
        with sqlite3.connect(config.database_file) as database:
            assert {
                row[0]
                for row in database.execute("SELECT pid FROM events WHERE event_type='connection'")
            } == expected


def test_ambiguous_source_address_never_invents_process_attribution():
    sensor = Sensor(None, 10)
    sensor.records = [
        SocketRecord(
            ("::1", 4000),
            ("::1", 5000),
            "tcp",
            ProcessInfo(pid=1, started_at=1, attribution="socket_snapshot"),
        ),
        SocketRecord(
            ("::1", 4000),
            ("::1", 6000),
            "tcp",
            ProcessInfo(pid=2, started_at=2, attribution="socket_snapshot"),
        ),
    ]
    assert sensor.resolve(("::1", 4000)).pid is None
    assert sensor.resolve(("::1", 4000), ("::1", 6000)).pid == 2
