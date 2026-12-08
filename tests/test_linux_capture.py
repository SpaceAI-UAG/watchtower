import json
import os
import sys
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace

import pytest

from watchtower import linux_capture


@pytest.mark.parametrize("machine", ["aarch64", "arm64", "x86_64", "amd64"])
@pytest.mark.parametrize("selector", [None, "1234,!excluded"])
def test_redirector_installs_initial_filter_and_restores_state(monkeypatch, machine, selector):
    original = lambda: Path("upstream-helper")  # noqa: E731
    native = SimpleNamespace(executable_path=original)
    monkeypatch.setitem(sys.modules, "mitmproxy_linux", native)
    monkeypatch.setattr(linux_capture.platform, "machine", lambda: machine)
    monkeypatch.setenv("WATCHTOWER_NATIVE_SELECTOR", "previous-value")
    with pytest.raises(RuntimeError, match="test-error"), linux_capture.linux_redirector(selector):
        assert native.executable_path().is_file()
        expected = f"{selector},!{os.getpid()}" if selector else f"!{os.getpid()}"
        assert os.environ["WATCHTOWER_NATIVE_SELECTOR"] == expected
        raise RuntimeError("test-error")
    assert native.executable_path is original
    assert os.environ["WATCHTOWER_NATIVE_SELECTOR"] == "previous-value"


def test_redirector_removes_temporary_environment(monkeypatch):
    monkeypatch.setitem(sys.modules, "mitmproxy_linux", SimpleNamespace(executable_path=None))
    monkeypatch.setattr(linux_capture.platform, "machine", lambda: "x86_64")
    monkeypatch.delenv("WATCHTOWER_NATIVE_SELECTOR", raising=False)
    with linux_capture.linux_redirector(None):
        assert "WATCHTOWER_NATIVE_SELECTOR" in os.environ
    assert "WATCHTOWER_NATIVE_SELECTOR" not in os.environ


def test_unsupported_architecture_fails_before_capture(monkeypatch):
    native = SimpleNamespace(executable_path=None)
    monkeypatch.setitem(sys.modules, "mitmproxy_linux", native)
    monkeypatch.setattr(linux_capture.platform, "machine", lambda: "riscv64")
    with pytest.raises(ValueError, match="unsupported_linux_capture_architecture"):
        with linux_capture.linux_redirector(None):
            pytest.fail("unsupported helper was accepted")
    assert native.executable_path is None


def test_selector_cannot_displace_the_agents_own_pid_exclusion(monkeypatch):
    native = SimpleNamespace(executable_path=None)
    monkeypatch.setitem(sys.modules, "mitmproxy_linux", native)
    with pytest.raises(ValueError, match="linux_capture_selector_too_many_rules"):
        with linux_capture.linux_redirector(",".join(str(pid) for pid in range(20))):
            pytest.fail("selector without room for self-exclusion was accepted")
    assert native.executable_path is None


@pytest.mark.parametrize("architecture,machine_id", [("aarch64", 183), ("x86_64", 62)])
def test_bundled_helpers_are_static_executable_elfs_matching_build_record(architecture, machine_id):
    directory = Path(linux_capture.__file__).parent / "_native"
    helper = directory / f"linux-{architecture}-redirector"
    data = helper.read_bytes()
    assert data[:6] == b"\x7fELF\x02\x01"  # ELF64, little endian
    assert int.from_bytes(data[18:20], "little") == machine_id
    assert os.access(helper, os.X_OK)
    offset = int.from_bytes(data[32:40], "little")
    size = int.from_bytes(data[54:56], "little")
    count = int.from_bytes(data[56:58], "little")
    # PT_INTERP would require a target-system dynamic linker or glibc version.
    assert all(
        int.from_bytes(data[start : start + 4], "little") != 3
        for start in range(offset, offset + count * size, size)
    )
    info = json.loads((Path(__file__).parents[1] / "native/build-info.json").read_text())
    assert sha256(data).hexdigest() == info["helpers"][helper.name]
