"""Private, bounded JSONL Unix-socket validator client and test server."""

import asyncio
import json
import os
import stat
import time
from collections import OrderedDict
from pathlib import Path
from typing import Literal

from pydantic import Field

from watchtower.models import Record, ValidationResult


class ValidationRequest(Record):
    schema_version: Literal[2] = 2
    request_id: str
    device_id: str
    endpoint_host: str
    endpoint_port: int
    endpoint_scheme: str | None
    protocol: str | None
    operation: str | None
    process_uid: int | None
    process_executable: str | None
    credential_kind: str
    credential_fingerprint: str = Field(pattern=r"^hmac-sha256:[0-9a-f]{64}$")


def check_socket(path: Path) -> None:
    info = path.lstat()
    if (
        not stat.S_ISSOCK(info.st_mode)
        or info.st_uid not in {os.getuid(), 0}
        or info.st_mode & 0o077
    ):
        raise ValueError("unsafe_socket")


class Validator:
    def __init__(self, path: Path | None, timeout: float):
        self.path = path
        self.timeout = timeout
        self.cache: OrderedDict[tuple, tuple[float, ValidationResult]] = OrderedDict()

    async def validate(self, request: ValidationRequest) -> ValidationResult:
        if self.path is None:
            return ValidationResult()
        key = (
            request.credential_fingerprint,
            request.credential_kind,
            request.endpoint_host,
            request.endpoint_port,
            request.endpoint_scheme,
            request.protocol,
            request.operation,
            request.process_uid,
            request.process_executable,
            request.device_id,
        )
        cached = self.cache.get(key)
        if cached and cached[0] > time.monotonic():
            self.cache.move_to_end(key)
            return cached[1].model_copy()
        result = await self._exchange(request)
        if result.ttl_seconds:
            self.cache[key] = (time.monotonic() + result.ttl_seconds, result)
            self.cache.move_to_end(key)
            while len(self.cache) > 1024:
                self.cache.popitem(last=False)
        return result

    async def _exchange(self, request: ValidationRequest) -> ValidationResult:
        writer = None
        try:
            async with asyncio.timeout(self.timeout):
                check_socket(self.path)
                reader, writer = await asyncio.open_unix_connection(self.path, limit=4096)
                writer.write(request.model_dump_json().encode() + b"\n")
                await writer.drain()
                data = json.loads(await reader.readline())
                if not isinstance(data, dict):
                    raise ValueError("invalid_response_type")
                if data.pop("request_id", None) != request.request_id:
                    raise ValueError("mismatched_request")
                return ValidationResult.model_validate(data)
        except TimeoutError:
            return ValidationResult(validity="error", reason="validator_timeout")
        except (OSError, ValueError, TypeError):
            return ValidationResult(validity="error", reason="validator_unavailable_or_invalid")
        finally:
            if writer is not None:
                writer.close()
                # Do not let an unresponsive peer delay capture shutdown.


async def mock_server(path: Path) -> None:  # noqa: ASYNC240
    """Always unverified; never calls providers or persists received credentials."""
    parent = path.parent
    if not parent.is_dir() or parent.stat().st_uid != os.getuid():
        raise ValueError("socket_parent_not_owned")
    if parent.stat().st_mode & 0o077:
        raise ValueError("socket_parent_not_private")
    if path.exists() or path.is_symlink():
        raise ValueError("socket_already_exists")

    async def handle(reader, writer):
        try:
            async with asyncio.timeout(2):
                request = ValidationRequest.model_validate_json(await reader.readline())
                result = ValidationResult(reason="mock_no_verification").model_dump()
                result["request_id"] = request.request_id
                writer.write(json.dumps(result).encode() + b"\n")
                await writer.drain()
        except (TimeoutError, ValueError, OSError):
            pass
        finally:
            writer.close()

    server = await asyncio.start_unix_server(handle, path, limit=32768)
    path.chmod(0o600)
    try:
        async with server:
            await server.serve_forever()
    finally:
        path.unlink(missing_ok=True)
