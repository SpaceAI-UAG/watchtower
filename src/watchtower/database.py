"""Local SQLite observations, with explicitly enabled private HTTP records."""

import json
import os
import sqlite3
import threading
from dataclasses import dataclass
from typing import Literal

from watchtower.config import Config, private_file
from watchtower.credentials import Identity
from watchtower.models import Event


@dataclass(repr=False)
class RawMessage:
    direction: Literal["request", "response"]
    method: str
    url: str
    headers: list[tuple[str, str]]
    body: bytes
    body_bytes: int
    body_truncated: bool
    complete: bool = True
    status_code: int | None = None


SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    event_id TEXT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    event_type TEXT NOT NULL,
    device_id TEXT NOT NULL,
    flow_id TEXT,
    connection_id TEXT,
    pid INTEGER,
    endpoint_host TEXT,
    endpoint_port INTEGER,
    model TEXT,
    protocol TEXT,
    data_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS events_time ON events(timestamp);
CREATE INDEX IF NOT EXISTS events_flow ON events(flow_id);
CREATE INDEX IF NOT EXISTS events_model ON events(model);
CREATE TABLE IF NOT EXISTS http_messages (
    event_id TEXT PRIMARY KEY REFERENCES events(event_id),
    flow_id TEXT NOT NULL,
    direction TEXT NOT NULL CHECK(direction IN ('request', 'response')),
    method TEXT NOT NULL,
    url TEXT NOT NULL,
    headers_json TEXT NOT NULL,
    body BLOB NOT NULL,
    body_bytes INTEGER NOT NULL,
    body_truncated INTEGER NOT NULL,
    complete INTEGER NOT NULL,
    status_code INTEGER
);
CREATE INDEX IF NOT EXISTS messages_flow ON http_messages(flow_id, direction);
CREATE TABLE IF NOT EXISTS credentials (
    event_id TEXT NOT NULL REFERENCES events(event_id),
    flow_id TEXT,
    kind TEXT NOT NULL,
    location TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    secret TEXT NOT NULL,
    PRIMARY KEY(event_id, kind, location, fingerprint)
);
CREATE INDEX IF NOT EXISTS credentials_fingerprint ON credentials(fingerprint);
PRAGMA user_version=1;
"""


class Database:
    def __init__(self, config: Config, identity: Identity):
        fd = private_file(config.database_file, append=True)
        os.close(fd)
        self.identity = identity
        self.store_raw = config.store_raw
        self.lock = threading.Lock()
        self.connection = sqlite3.connect(
            config.database_file, timeout=0.1, check_same_thread=False
        )
        try:
            if self.connection.execute("PRAGMA user_version").fetchone()[0] not in {0, 1}:
                raise ValueError("unsupported_database_version")
            self.connection.execute("PRAGMA journal_mode=WAL")
            self.connection.execute("PRAGMA synchronous=NORMAL")
            self.connection.execute("PRAGMA foreign_keys=ON")
            self.connection.executescript(SCHEMA)
        except Exception:
            self.connection.close()
            raise

    def write(self, event: Event, raw: RawMessage | None = None, credentials=()):
        # Engine runs this on worker threads. Serialize validator/writer transactions.
        with self.lock, self.connection:
            target = event.endpoint
            self.connection.execute(
                "INSERT INTO events VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    event.event_id,
                    event.timestamp.isoformat(),
                    event.event_type,
                    event.device_id,
                    event.flow_id,
                    event.connection_id,
                    event.process.pid,
                    target.host if target else None,
                    target.port if target else None,
                    event.model,
                    event.protocol,
                    event.model_dump_json(),
                ),
            )
            if not self.store_raw or raw is None:
                return
            self.connection.execute(
                "INSERT INTO http_messages VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    event.event_id,
                    event.flow_id,
                    raw.direction,
                    raw.method,
                    raw.url,
                    json.dumps(raw.headers),
                    raw.body,
                    raw.body_bytes,
                    raw.body_truncated,
                    raw.complete,
                    raw.status_code,
                ),
            )
            self.connection.executemany(
                "INSERT INTO credentials VALUES (?, ?, ?, ?, ?, ?)",
                [
                    (
                        event.event_id,
                        event.flow_id,
                        credential.kind,
                        credential.location,
                        self.identity.fingerprint(credential.secret),
                        credential.secret,
                    )
                    for credential in credentials
                ],
            )

    def close(self):
        with self.lock:
            self.connection.close()
