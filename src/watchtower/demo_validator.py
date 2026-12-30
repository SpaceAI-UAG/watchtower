"""Test-only fingerprint registry; never verifies keys with an AI provider."""

import argparse
import asyncio
import json
import os
import signal
import stat
from pathlib import Path

from watchtower.credentials import Identity
from watchtower.models import ValidationResult
from watchtower.validation import ValidationRequest


def enroll(state: Path, key: str) -> None:
    if not key.startswith("dummy-watchtower-stand-"):
        raise ValueError("demo_keys_only")
    identity = Identity(state)
    path = state / "demo-approved.json"
    fingerprints = []
    if path.exists():
        previous = json.loads(path.read_text())
        if previous["device_id"] == identity.device_id:
            fingerprints = previous["fingerprints"]
    fingerprints = list(dict.fromkeys([*fingerprints, identity.fingerprint(key)]))[-256:]
    temporary = path.with_suffix(".tmp")
    temporary.write_text(
        json.dumps({"device_id": identity.device_id, "fingerprints": fingerprints})
    )
    temporary.chmod(0o600)
    temporary.replace(path)


def classify(request: ValidationRequest, registry: Path) -> ValidationResult:
    try:
        approved = json.loads(registry.read_text())
        if approved["device_id"] != request.device_id:
            return ValidationResult(reason="demo_installation_mismatch")
        fingerprints = approved["fingerprints"]
        if not isinstance(fingerprints, list) or not all(isinstance(x, str) for x in fingerprints):
            raise ValueError("invalid_registry")
        allowed = request.credential_fingerprint in fingerprints
        return ValidationResult(
            authorization="allowed" if allowed else "denied",
            reason="demo_registered_key" if allowed else "demo_key_not_registered",
        )
    except (OSError, ValueError, KeyError, TypeError):
        return ValidationResult(validity="error", reason="demo_registry_unavailable")


async def serve(path: Path, registry: Path, ready: asyncio.Event | None = None):
    parent = path.parent.stat()
    if parent.st_uid != os.getuid() or parent.st_mode & 0o077:
        raise ValueError("socket_parent_not_private_or_owned")
    if path.exists() or path.is_symlink():
        previous = path.lstat()
        if not stat.S_ISSOCK(previous.st_mode) or previous.st_uid != os.getuid():
            raise ValueError("unsafe_existing_socket")
        path.unlink()

    async def handle(reader, writer):
        try:
            async with asyncio.timeout(2):
                request = ValidationRequest.model_validate_json(await reader.readline())
                result = await asyncio.to_thread(classify, request, registry)
                reply = {"request_id": request.request_id, **result.model_dump()}
                writer.write(json.dumps(reply).encode() + b"\n")
                await writer.drain()
        except (TimeoutError, ValueError, OSError):
            pass
        finally:
            writer.close()

    server = await asyncio.start_unix_server(handle, path, limit=32768)
    path.chmod(0o600)
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    loop.add_signal_handler(signal.SIGTERM, stop.set)
    try:
        async with server:
            if ready is not None:
                ready.set()
            await stop.wait()
    finally:
        loop.remove_signal_handler(signal.SIGTERM)
        path.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-dir", type=Path, default=Path("/var/lib/watchtower"))
    args = parser.parse_args()
    state = args.state_dir.expanduser().resolve()
    asyncio.run(serve(state / "demo-validator.sock", state / "demo-approved.json"))


if __name__ == "__main__":
    main()
