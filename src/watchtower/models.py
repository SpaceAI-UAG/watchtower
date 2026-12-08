"""Versioned sanitized events. Optional raw HTTP records live separately in SQLite."""

from datetime import UTC, datetime
from typing import Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

Validity = Literal["unverified", "valid", "invalid", "error"]
Authorization = Literal["unknown", "allowed", "denied"]
Visibility = Literal["metadata", "headers", "content", "partial"]


class Record(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ProcessInfo(Record):
    pid: int | None = None
    started_at: float | None = None
    uid: int | None = None
    executable: str | None = None
    name: str | None = None
    parent_pid: int | None = None
    attribution: Literal["socket_snapshot", "native_redirector", "unknown"] = "unknown"


class Endpoint(Record):
    host: str
    port: int
    transport: str = "tcp"
    scheme: str | None = None
    scope: Literal["loopback", "private", "external", "unknown"] = "unknown"
    provider: str | None = None


class ValidationResult(Record):
    validity: Validity = "unverified"
    authorization: Authorization = "unknown"
    reason: str = "not_configured"
    ttl_seconds: int = Field(default=0, ge=0, le=3600)


class CredentialObservation(Record):
    kind: str
    location: str
    fingerprint: str
    validation: ValidationResult = Field(default_factory=ValidationResult)


class Event(Record):
    schema_version: Literal[1] = 1
    event_id: str = Field(default_factory=lambda: str(uuid4()))
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    event_type: Literal[
        "request_headers", "request", "response", "connection", "diagnostic", "validation"
    ]
    flow_id: str | None = None
    connection_id: str | None = None
    device_id: str
    capture_source: str
    process: ProcessInfo = Field(default_factory=ProcessInfo)
    endpoint: Endpoint | None = None
    visibility: Visibility = "metadata"
    ai_classification: Literal["recognized", "suspected", "unknown"] = "unknown"
    protocol: str | None = None
    operation: str | None = None
    model: str | None = None
    credentials: list[CredentialObservation] = Field(default_factory=list)
    status_code: int | None = None
    response_bytes: int = 0
    response_streamed: bool = False
    capture_issue: str | None = None
    detail: str | None = None
