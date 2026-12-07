"""Extract only authorization material, never key-shaped strings in prompts."""

import hashlib
import hmac
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import parse_qsl

from watchtower.config import private_dir, private_file


@dataclass(frozen=True)
class Credential:
    kind: str
    location: str
    secret: str = field(repr=False)


class Identity:
    def __init__(self, state_dir: Path):
        import fcntl

        private_dir(state_dir)
        fd = private_file(state_dir / "identity.lock", append=True)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            self._load(state_dir)
        finally:
            os.close(fd)

    def _load(self, state_dir: Path):
        path = state_dir / "identity.json"
        if not path.exists():
            fd = private_file(path, exclusive=True)
            with os.fdopen(fd, "w") as stream:
                json.dump(
                    {"device_id": os.urandom(16).hex(), "hmac_key": os.urandom(32).hex()},
                    stream,
                )
        if path.is_symlink() or path.stat().st_uid != os.getuid():
            raise ValueError("identity_not_owned_or_symlink")
        path.chmod(0o600)
        data = json.loads(path.read_text())
        self.device_id = data["device_id"]
        self._key = bytes.fromhex(data["hmac_key"])
        if len(self._key) != 32:
            raise ValueError("invalid_hmac_key")

    def fingerprint(self, secret: str) -> str:
        digest = hmac.new(self._key, secret.encode(), hashlib.sha256).hexdigest()
        return "hmac-sha256:" + digest


def extract(
    headers: list[tuple[str, str]], query: str, *, google_api: bool = False
) -> list[Credential]:
    found = []
    for name, value in headers:
        lower = name.lower()
        value = value.strip()
        if not value:
            continue
        if lower == "authorization":
            scheme, separator, secret = value.partition(" ")
            if scheme.lower() == "bearer" and separator and secret.strip():
                found.append(Credential("bearer", "header:authorization", secret.strip()))
        elif lower in {"x-api-key", "api-key", "x-goog-api-key"}:
            found.append(Credential("api_key", "header:" + lower, value))
    if google_api:
        for name, value in parse_qsl(query, keep_blank_values=False):
            if name == "key":
                found.append(Credential("api_key", "query:key", value))
    return list(dict.fromkeys(found))


def redact(value, secrets: list[str]):
    """Final defense before serialization, including attacker-controlled model/host fields."""
    if isinstance(value, str):
        for secret in sorted(set(secrets), key=len, reverse=True):
            if secret:
                value = value.replace(secret, "[redacted]")
        return value
    if isinstance(value, list):
        return [redact(item, secrets) for item in value]
    if isinstance(value, dict):
        return {key: redact(item, secrets) for key, item in value.items()}
    return value
