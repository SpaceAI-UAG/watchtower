"""Socket snapshots and native redirector attribution; no command-line capture."""

import asyncio
import json
import os
import socket
from dataclasses import dataclass
from pathlib import Path

import psutil

from watchtower.models import ProcessInfo
from watchtower.validation import check_socket


def process_info(pid: int | None, attribution: str = "socket_snapshot") -> ProcessInfo:
    if pid is None:
        return ProcessInfo()
    try:
        process = psutil.Process(pid)
        with process.oneshot():
            return ProcessInfo(
                pid=pid,
                started_at=process.create_time(),
                uid=process.uids().real if hasattr(process, "uids") else None,
                executable=process.exe(),
                name=process.name(),
                parent_pid=process.ppid(),
                attribution=attribution,
            )
    except (psutil.Error, OSError):
        # A PID without a start time cannot safely identify a process after PID reuse.
        return ProcessInfo()


@dataclass
class SocketRecord:
    source: tuple[str, int]
    destination: tuple[str, int]
    transport: str
    process: ProcessInfo

    @property
    def key(self):
        return (
            self.process.pid,
            self.process.started_at,
            self.source,
            self.destination,
            self.transport,
        )

    def as_dict(self):
        return {
            "source": self.source,
            "destination": self.destination,
            "transport": self.transport,
            "process": self.process.model_dump(),
        }


def snapshot(limit: int) -> tuple[list[SocketRecord], str | None]:
    try:
        connections = psutil.net_connections(kind="inet")
    except (psutil.Error, OSError):
        return [], "socket_access_denied"
    records = []
    processes = {}
    for connection in connections:
        if not connection.laddr or not connection.raddr:
            continue
        if connection.status not in {"ESTABLISHED", "SYN_SENT", "NONE"}:
            continue
        if connection.pid not in processes:
            processes[connection.pid] = process_info(connection.pid)
        records.append(
            SocketRecord(
                (connection.laddr.ip, connection.laddr.port),
                (connection.raddr.ip, connection.raddr.port),
                "tcp" if connection.type == socket.SOCK_STREAM else "udp",
                processes[connection.pid],
            )
        )
        if len(records) >= limit:
            return records, "socket_snapshot_limit"
    return records, None


class Sensor:
    def __init__(self, path: Path | None, limit: int):
        self.path = path
        self.limit = limit
        self.records: list[SocketRecord] = []
        self.issue: str | None = None

    async def refresh(self):
        if self.path is None:
            self.records, self.issue = await asyncio.to_thread(snapshot, self.limit)
            return
        writer = None
        try:
            async with asyncio.timeout(2):
                check_socket(self.path)
                reader, writer = await asyncio.open_unix_connection(self.path, limit=10000000)
                writer.write(b'{"schema_version":1,"operation":"snapshot"}\n')
                await writer.drain()
                payload = json.loads(await reader.readline())
                if payload["schema_version"] != 1:
                    raise ValueError("sensor_version")
                self.records = [
                    SocketRecord(
                        tuple(row["source"]),
                        tuple(row["destination"]),
                        row["transport"],
                        ProcessInfo.model_validate(row["process"]),
                    )
                    for row in payload["connections"][: self.limit]
                ]
                self.issue = payload["issue"]
        except (OSError, ValueError, TypeError, KeyError, TimeoutError):
            self.records = []
            self.issue = "sensor_unavailable_or_invalid"
        finally:
            if writer is not None:
                writer.close()

    def resolve(self, source, destination=None) -> ProcessInfo:
        if not source:
            return ProcessInfo()
        matches = [
            record.process
            for record in self.records
            if record.source == tuple(source[:2])
            and (destination is None or record.destination == tuple(destination[:2]))
            and record.process.pid is not None
        ]
        identities = {(row.pid, row.started_at) for row in matches}
        return matches[0] if len(identities) == 1 else ProcessInfo()


async def serve_sensor(path: Path, limit: int, client_uid: int) -> None:  # noqa: ASYNC240
    parent = path.parent
    info = parent.lstat()
    if parent.is_symlink() or not parent.is_dir() or info.st_uid != client_uid:
        raise ValueError("sensor_parent_not_owned_by_client")
    if info.st_mode & 0o077:
        raise ValueError("sensor_parent_not_private")
    if path.exists() or path.is_symlink():
        raise ValueError("socket_already_exists")

    async def handle(reader, writer):
        try:
            async with asyncio.timeout(3):
                request = json.loads(await reader.readline())
                if request != {"schema_version": 1, "operation": "snapshot"}:
                    return
                records, issue = await asyncio.to_thread(snapshot, limit)
                writer.write(
                    json.dumps(
                        {
                            "schema_version": 1,
                            "connections": [r.as_dict() for r in records],
                            "issue": issue,
                        }
                    ).encode()
                    + b"\n"
                )
                await writer.drain()
        except (OSError, ValueError, TimeoutError):
            pass
        finally:
            writer.close()

    server = await asyncio.start_unix_server(handle, path, limit=1024)
    path.chmod(0o600)
    if os.getuid() == 0:
        os.chown(path, client_uid, -1)
    try:
        async with server:
            await server.serve_forever()
    finally:
        path.unlink(missing_ok=True)
