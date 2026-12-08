#!/usr/bin/env python3
"""Rebuild the bundled helper on Linux from verified upstream source."""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tarfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VERSION = "0.12.16"
SOURCE_SHA256 = "2e661e5e0c7cf37e0d100b22126180ec07c619de96093f06ad655160a5f35f53"
SOURCE_URL = (
    "https://files.pythonhosted.org/packages/97/26/"
    "1ecf0cb64ab46c4d04a06f4300b79d4557321ded7317f290652e76e3a8a8/"
    f"mitmproxy_linux-{VERSION}.tar.gz"
)
ARCHITECTURES = {"x86_64": 62, "aarch64": 183}


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build(args):
    if sys.platform != "linux":
        raise SystemExit("The eBPF build requires Linux. Use a Linux VM on macOS.")
    native = ROOT / "native"
    output = ROOT / "src/watchtower/_native"
    work = args.work_dir.resolve()
    work.mkdir(parents=True, exist_ok=True)
    archive = work / f"mitmproxy_linux-{VERSION}.tar.gz"
    if not archive.exists():
        with urllib.request.urlopen(SOURCE_URL, timeout=60) as response:
            archive.write_bytes(response.read())
    if sha256(archive) != SOURCE_SHA256:
        raise SystemExit("Upstream archive SHA256 mismatch")
    fingerprint = hashlib.sha256(
        (native / "mitmproxy-linux.patch").read_bytes() + (native / "Cargo.lock").read_bytes()
    ).hexdigest()
    directory = work / f"source-{fingerprint[:16]}"
    source = directory / f"mitmproxy_linux-{VERSION}"
    if not (directory / ".prepared").exists():
        if directory.exists():
            shutil.rmtree(directory)
        directory.mkdir()
        with tarfile.open(archive) as tar:
            tar.extractall(directory, filter="data")
        subprocess.run(
            ["patch", "--batch", "-p1", "-i", str(native / "mitmproxy-linux.patch")],
            cwd=source,
            check=True,
        )
        shutil.copyfile(native / "Cargo.lock", source / "Cargo.lock")
        (directory / ".prepared").touch()
    env = os.environ | {
        "RUSTUP_TOOLCHAIN": args.toolchain,
        "CARGO_PROFILE_RELEASE_STRIP": "symbols",
    }
    output.mkdir(parents=True, exist_ok=True)
    for architecture in args.architecture or ARCHITECTURES:
        target = f"{architecture}-unknown-linux-musl"
        subprocess.run(
            [
                "cargo",
                "zigbuild",
                "--locked",
                "--release",
                "--target",
                target,
                "-p",
                "mitmproxy-linux",
            ],
            cwd=source,
            env=env,
            check=True,
        )
        binary = source / f"target/{target}/release/mitmproxy-linux-redirector"
        header = binary.read_bytes()[:20]
        if (
            header[:6] != b"\x7fELF\x02\x01"
            or int.from_bytes(header[18:20], "little") != (ARCHITECTURES[architecture])
        ):
            raise SystemExit(f"Unexpected ELF architecture for {binary}")
        destination = output / f"linux-{architecture}-redirector"
        shutil.copyfile(binary, destination)
        destination.chmod(0o755)
        print(f"{sha256(destination)}  {destination.name}", flush=True)
    metadata = json.loads(
        subprocess.check_output(
            ["cargo", "metadata", "--locked", "--format-version", "1"], cwd=source, env=env
        )
    )
    notices = ["Watchtower Linux redirector third-party notices\n"]
    for package in sorted(metadata["packages"], key=lambda p: (p["name"], p["version"])):
        notices.append(f"\n## {package['name']} {package['version']} ({package['license']})\n")
        package_root = Path(package["manifest_path"]).parent
        licenses = sorted(
            p
            for p in package_root.iterdir()
            if p.is_file()
            and p.name.upper().startswith(("LICENSE", "LICENCE", "COPYING", "NOTICE"))
        )
        if package["license_file"]:
            licenses.append(package_root / package["license_file"])
        for license_path in dict.fromkeys(licenses):
            notices.append(f"\n{license_path.name}\n{license_path.read_text(errors='replace')}\n")
    (native / "THIRD_PARTY_NOTICES").write_text("".join(notices))
    info = {
        "upstream_version": VERSION,
        "source_sha256": SOURCE_SHA256,
        "patch_sha256": sha256(native / "mitmproxy-linux.patch"),
        "cargo_lock_sha256": sha256(native / "Cargo.lock"),
        "toolchain": args.toolchain,
        "helpers": {p.name: sha256(p) for p in sorted(output.glob("linux-*-redirector"))},
    }
    (native / "build-info.json").write_text(json.dumps(info, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--architecture", action="append", choices=ARCHITECTURES)
    parser.add_argument("--work-dir", type=Path, default=ROOT / ".native-build")
    parser.add_argument("--toolchain", default="nightly-2026-12-06")
    build(parser.parse_args())
