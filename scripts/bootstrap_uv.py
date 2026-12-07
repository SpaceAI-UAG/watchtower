"""Install the pinned uv Linux binary from its SHA256-verified PyPI wheel in a test VM."""

import hashlib
import io
import json
import os
import platform
import urllib.request
import zipfile
from pathlib import Path

VERSION = "0.12.19"


def main():
    if platform.system() != "Linux":
        raise SystemExit("VM bootstrap is Linux-only")
    architecture = {"aarch64": "aarch64", "x86_64": "x86_64"}[platform.machine()]
    with urllib.request.urlopen(f"https://pypi.org/pypi/uv/{VERSION}/json", timeout=30) as reply:
        metadata = json.load(reply)
    wheel = next(
        item
        for item in metadata["urls"]
        if item["filename"].endswith(".whl")
        and "manylinux_2_17_" + architecture in item["filename"]
    )
    with urllib.request.urlopen(wheel["url"], timeout=60) as reply:
        payload = reply.read()
    if hashlib.sha256(payload).hexdigest() != wheel["digests"]["sha256"]:
        raise SystemExit("uv wheel digest mismatch")
    with zipfile.ZipFile(io.BytesIO(payload)) as archive:
        binary = next(name for name in archive.namelist() if name.endswith("/uv"))
        content = archive.read(binary)
    if not content.startswith(b"\x7fELF"):
        raise SystemExit("unexpected uv binary format")
    target = Path.home() / ".local/bin/uv"
    target.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(target, os.O_CREAT | os.O_WRONLY | os.O_TRUNC | os.O_NOFOLLOW, 0o700)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(content)
    target.chmod(0o700)
    print(f"Installed uv {VERSION} in test VM")


if __name__ == "__main__":
    main()
