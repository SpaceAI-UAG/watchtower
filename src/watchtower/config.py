"""Small TOML configuration with private local state."""

import os
import re
import stat
import tomllib
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class Config(BaseModel):
    model_config = ConfigDict(extra="forbid")

    state_dir: Path = Path("~/.local/state/watchtower")
    listen_host: str = "127.0.0.1"
    listen_port: int = Field(default=8080, ge=1, le=65535)
    body_limit: int = Field(default=65536, ge=1024, le=1048576)
    queue_size: int = Field(default=256, ge=1, le=10000)
    workers: int = Field(default=4, ge=1, le=32)
    validation_timeout: float = Field(default=1.0, gt=0, le=30)
    upstream_ca: Path | None = None
    validator_socket: Path | None = None
    sensor_socket: Path | None = None
    sensor_interval: float = Field(default=0.5, ge=0.1, le=60)
    sensor_max_connections: int = Field(default=10000, ge=1, le=100000)
    capture_selector: str | None = None
    inspection_scope: Literal["endpoints", "all"] = "endpoints"
    inspection_endpoints: list[str] = Field(default_factory=list)
    ignore_hosts: list[str] = Field(default_factory=list)
    database_enabled: bool = False
    store_raw: bool = False
    raw_body_limit: int = Field(default=1048576, ge=1024, le=1048576)

    @model_validator(mode="after")
    def raw_storage_requires_database(self):
        if self.store_raw and not self.database_enabled:
            raise ValueError("raw_storage_requires_database")
        return self

    @field_validator("inspection_endpoints")
    @classmethod
    def normalize_endpoints(cls, values: list[str]) -> list[str]:
        for value in values:
            parsed = urlsplit("//" + value)
            host = parsed.hostname
            port = parsed.port
            if not host or not port or authority(host, port) != value.lower():
                raise ValueError("use an exact host:port or [IPv6]:port")
        return list(dict.fromkeys(value.lower() for value in values))

    def inspects(self, host: str, port: int) -> bool:
        return self.inspection_scope == "all" or authority(host, port) in self.inspection_endpoints

    def inspection_patterns(self) -> list[str]:
        if self.inspection_scope == "all":
            return []
        patterns = []
        for value in self.inspection_endpoints:
            # mitmproxy's connection matcher may receive either IPv6 authority form.
            forms = [value, value.replace("[", "").replace("]", "")] if "[" in value else [value]
            patterns.extend(f"^{re.escape(form)}$" for form in dict.fromkeys(forms))
        return patterns or [r"(?!)"]

    @classmethod
    def load(cls, path: Path | None) -> "Config":
        data = tomllib.loads(path.read_text()) if path else {}
        config = cls.model_validate(data)
        config.state_dir = config.state_dir.expanduser().resolve()
        for name in ("validator_socket", "sensor_socket", "upstream_ca"):
            value = getattr(config, name)
            if value is not None:
                setattr(config, name, value.expanduser().resolve())
        return config

    @property
    def event_file(self) -> Path:
        return self.state_dir / "events.jsonl"

    @property
    def database_file(self) -> Path:
        return self.state_dir / "watchtower.sqlite3"


def authority(host: str, port: int) -> str:
    host = host.lower().strip("[]")
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    info = path.lstat()
    if path.is_symlink() or not path.is_dir() or info.st_uid != os.getuid():
        raise ValueError("state_directory_not_owned_or_symlink")
    path.chmod(0o700)


def private_file(path: Path, *, append: bool = False, exclusive: bool = False) -> int:
    flags = os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
    if append:
        flags |= os.O_APPEND
    if exclusive:
        flags |= os.O_EXCL
    fd = os.open(path, flags, 0o600)
    info = os.fstat(fd)
    if info.st_uid != os.getuid() or not stat.S_ISREG(info.st_mode):
        os.close(fd)
        raise ValueError("file_not_owned")
    os.fchmod(fd, 0o600)
    if not append:
        os.ftruncate(fd, 0)
    return fd
