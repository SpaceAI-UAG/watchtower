"""Bounded observation pipeline. It never waits for validation in a traffic hook."""

import asyncio
import json
import os
import sys
from dataclasses import dataclass

from watchtower.config import Config, private_file
from watchtower.credentials import Credential, Identity, redact
from watchtower.models import CredentialObservation, Event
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


class Engine:
    def __init__(self, config: Config):
        self.config = config
        self.identity = Identity(config.state_dir)
        self.sink = EventSink(config)
        self.sensor = Sensor(config.sensor_socket, config.sensor_max_connections)
        self.validator = Validator(config.validator_socket, config.validation_timeout)
        self.queue: asyncio.Queue[Job] = asyncio.Queue(config.queue_size)
        self.tasks: list[asyncio.Task] = []
        self.dropped = 0
        self.sink_failures = 0
        self._closed = False

    def event(self, event_type: str, **fields) -> Event:
        return Event(
            event_type=event_type,
            device_id=self.identity.device_id,
            capture_source="proxy",
            **fields,
        )

    def submit(self, event: Event, credentials: list[Credential] | None = None, *, validate=False):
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
            self.queue.put_nowait(Job(event, validate))
        except asyncio.QueueFull:
            self.dropped += 1

    async def start(self):
        self.tasks = [asyncio.create_task(self._worker()) for _ in range(self.config.workers)]
        self.tasks.append(asyncio.create_task(self._observe_sockets()))

    async def _worker(self):
        while True:
            job = await self.queue.get()
            try:
                event = job.event
                if job.validate and event.endpoint:
                    for observation in event.credentials:
                        request = ValidationRequest(
                            request_id=event.event_id,
                            device_id=event.device_id,
                            endpoint_host=event.endpoint.host,
                            endpoint_port=event.endpoint.port,
                            endpoint_scheme=event.endpoint.scheme,
                            protocol=event.protocol,
                            operation=event.operation,
                            process_uid=event.process.uid,
                            process_executable=event.process.executable,
                            credential_kind=observation.kind,
                            credential_fingerprint=observation.fingerprint,
                        )
                        observation.validation = await self.validator.validate(request)
                self.sink.write(event)
            except (OSError, ValueError, TypeError):
                self.sink_failures += 1
                print("watchtower: observation_failed", file=sys.stderr)
            finally:
                self.queue.task_done()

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
                self.submit(event)
            previous = current
            if self.sensor.issue != last_issue and self.sensor.issue:
                self.submit(
                    self.event(
                        "diagnostic",
                        capture_issue=self.sensor.issue,
                        detail="socket_discovery_degraded",
                    )
                )
            last_issue = self.sensor.issue
            await asyncio.sleep(self.config.sensor_interval)

    async def close(self):
        if self._closed:
            return
        if self.tasks:
            self.tasks[-1].cancel()  # Stop producer before draining.
            await asyncio.gather(self.tasks[-1], return_exceptions=True)
            try:
                async with asyncio.timeout(3):
                    await self.queue.join()
            except TimeoutError:
                self.dropped += self.queue.qsize()
            for task in self.tasks[:-1]:
                task.cancel()
            await asyncio.gather(*self.tasks[:-1], return_exceptions=True)
        self._closed = True
        self.sink.write(
            self.event(
                "diagnostic",
                detail=f"shutdown_dropped={self.dropped};sink_failures={self.sink_failures}",
            )
        )
        self.sink.close()
