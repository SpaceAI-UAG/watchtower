"""Bounded observation pipeline. It never waits for validation in a traffic hook."""

import asyncio
import json
import os
import sqlite3
import sys
from dataclasses import dataclass

from watchtower.config import Config, private_file
from watchtower.credentials import Credential, Identity, redact
from watchtower.database import Database, RawMessage
from watchtower.models import CredentialObservation, Event, ValidationResult
from watchtower.platforms import Sensor
from watchtower.protocols import endpoint
from watchtower.validation import ValidationRequest, Validator


class EventSink:
    def __init__(self, config: Config):
        self.stream = os.fdopen(private_file(config.event_file, append=True), "a", buffering=1)

    def write(self, event: Event):
        self.stream.write(json.dumps(event.model_dump(mode="json"), ensure_ascii=True) + "\n")

    def close(self):
        self.stream.close()


@dataclass
class Job:
    event: Event
    validate: bool = False
    raw: RawMessage | None = None
    credentials: tuple[Credential, ...] = ()


class Engine:
    def __init__(self, config: Config):
        self.config = config
        self.identity = Identity(config.state_dir)
        self.sink = EventSink(config)
        try:
            self.database = Database(config, self.identity) if config.database_enabled else None
        except Exception:
            self.sink.close()
            raise
        self.sensor = Sensor(config.sensor_socket, config.sensor_max_connections)
        self.validator = Validator(config.validator_socket, config.validation_timeout)
        self.queue: asyncio.Queue[Job] = asyncio.Queue(config.queue_size)
        self.validation_queue: asyncio.Queue[Event] = asyncio.Queue(config.queue_size)
        self.writer_task: asyncio.Task | None = None
        self.sensor_task: asyncio.Task | None = None
        self.validation_tasks: list[asyncio.Task] = []
        self.dropped = 0
        self.validation_dropped = 0
        self.sink_failures = 0
        self.database_failures = 0
        self._closed = False

    def event(self, event_type: str, **fields) -> Event:
        return Event(
            event_type=event_type,
            device_id=self.identity.device_id,
            capture_source="proxy",
            **fields,
        )

    def submit(
        self, event: Event, credentials: list[Credential] | None = None, *, validate=False, raw=None
    ):
        if self._closed:
            return
        if credentials:
            secrets = [credential.secret for credential in credentials]
            if event.model is not None:
                event.model = redact(event.model, secrets)
            if event.endpoint is not None:
                event.endpoint.host = redact(event.endpoint.host, secrets)
            for name in ("executable", "name"):
                value = getattr(event.process, name)
                if value is not None:
                    event.process = event.process.model_copy(update={name: redact(value, secrets)})
            event.credentials = [
                CredentialObservation(
                    kind=credential.kind,
                    location=credential.location,
                    fingerprint=self.identity.fingerprint(credential.secret),
                )
                for credential in credentials
            ]
        try:
            self.queue.put_nowait(
                Job(
                    event,
                    validate,
                    raw if self.config.store_raw else None,
                    tuple(credentials or ()) if self.config.store_raw and raw else (),
                )
            )
        except asyncio.QueueFull:
            self.dropped += 1

    async def start(self):
        self.writer_task = asyncio.create_task(self._write_observations())
        self.sensor_task = asyncio.create_task(self._observe_sockets())
        if self.config.validator_socket is not None:
            self.validation_tasks = [
                asyncio.create_task(self._validate_observations())
                for _ in range(self.config.workers)
            ]

    async def _write_observations(self):
        while True:
            job = await self.queue.get()
            try:
                event = job.event
                if (
                    job.validate
                    and self.config.validator_socket is not None
                    and event.endpoint
                    and event.credentials
                ):
                    if self.validation_queue.full():
                        self.validation_dropped += 1
                        reason = "validation_queue_full"
                    else:
                        reason = "validation_pending"
                        self.validation_queue.put_nowait(event)
                    for observation in event.credentials:
                        observation.validation = ValidationResult(reason=reason)
                await self._write_event(event, job.raw, job.credentials)
            finally:
                self.queue.task_done()

    async def _validate_observations(self):
        while True:
            event = await self.validation_queue.get()
            try:
                target = event.endpoint
                observations = []
                for observation in event.credentials:
                    request = ValidationRequest(
                        request_id=event.event_id,
                        device_id=event.device_id,
                        endpoint_host=target.host,
                        endpoint_port=target.port,
                        endpoint_scheme=target.scheme,
                        protocol=event.protocol,
                        operation=event.operation,
                        process_uid=event.process.uid,
                        process_executable=event.process.executable,
                        credential_kind=observation.kind,
                        credential_fingerprint=observation.fingerprint,
                    )
                    result = await self.validator.validate(request)
                    observations.append(observation.model_copy(update={"validation": result}))
                await self._write_event(
                    self.event(
                        "validation",
                        flow_id=event.flow_id,
                        connection_id=event.connection_id,
                        endpoint=target,
                        process=event.process,
                        protocol=event.protocol,
                        operation=event.operation,
                        credentials=observations,
                    )
                )
            except asyncio.CancelledError:
                self.validation_dropped += 1
                raise
            finally:
                self.validation_queue.task_done()

    async def _write_event(self, event: Event, raw=None, credentials=()):
        try:
            self.sink.write(event)
        except (OSError, ValueError, TypeError):
            self.sink_failures += 1
            print("watchtower: observation_failed", file=sys.stderr)
        if self.database:
            try:
                await asyncio.to_thread(self.database.write, event, raw, credentials)
            except (OSError, sqlite3.Error, ValueError, TypeError):
                self.database_failures += 1
                print("watchtower: database_write_failed", file=sys.stderr)

    async def _observe_sockets(self):
        previous = set()
        last_issue = None
        while True:
            await self.sensor.refresh()
            current = set()
            for record in self.sensor.records:
                current.add(record.key)
                if record.key in previous or record.process.pid == os.getpid():
                    continue
                target = endpoint(*record.destination)
                target.transport = record.transport
                event = self.event(
                    "connection",
                    process=record.process,
                    endpoint=target,
                    detail="socket_snapshot_observation",
                )
                event.capture_source = "socket_snapshot"
                if target.provider:
                    event.ai_classification = "suspected"
                # This background producer can wait for the bounded writer queue.
                # Publishing a whole snapshot with put_nowait drops its own tail.
                await self.queue.put(Job(event))
            previous = current
            if self.sensor.issue != last_issue and self.sensor.issue:
                await self.queue.put(
                    Job(
                        self.event(
                            "diagnostic",
                            capture_issue=self.sensor.issue,
                            detail="socket_discovery_degraded",
                        )
                    )
                )
            last_issue = self.sensor.issue
            await asyncio.sleep(self.config.sensor_interval)

    async def close(self):
        if self._closed:
            return
        self._closed = True
        if self.sensor_task and self.writer_task:
            self.sensor_task.cancel()
            await asyncio.gather(self.sensor_task, return_exceptions=True)
            await self.queue.join()
            self.writer_task.cancel()
            await asyncio.gather(self.writer_task, return_exceptions=True)
            try:
                async with asyncio.timeout(3):
                    await self.validation_queue.join()
            except TimeoutError:
                self.validation_dropped += self.validation_queue.qsize()
            for task in self.validation_tasks:
                task.cancel()
            await asyncio.gather(*self.validation_tasks, return_exceptions=True)
        await self._write_event(
            self.event(
                "diagnostic",
                detail=(
                    f"shutdown_dropped={self.dropped};sink_failures={self.sink_failures};"
                    f"validation_dropped={self.validation_dropped};"
                    f"database_failures={self.database_failures}"
                ),
            )
        )
        self.sink.close()
        if self.database:
            await asyncio.to_thread(self.database.close)
