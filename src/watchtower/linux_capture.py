"""Use the bundled Linux helper with the pinned mitmproxy native transport."""

import contextlib
import os
import platform
from pathlib import Path


@contextlib.contextmanager
def linux_redirector(selector: str | None):
    import mitmproxy_linux

    # The native map has 20 slots. Always reserve the final slot for self-exclusion.
    if selector and len(selector.split(",")) > 19:
        raise ValueError("linux_capture_selector_too_many_rules")
    architecture = platform.machine().lower()
    names = {
        "aarch64": "linux-aarch64-redirector",
        "arm64": "linux-aarch64-redirector",
        "x86_64": "linux-x86_64-redirector",
        "amd64": "linux-x86_64-redirector",
    }
    if architecture not in names:
        raise ValueError("unsupported_linux_capture_architecture")
    helper = Path(__file__).parent / "_native" / names[architecture]
    if not helper.is_file() or not os.access(helper, os.X_OK):
        raise ValueError("linux_capture_helper_missing_or_not_executable")

    original = mitmproxy_linux.executable_path
    variable = "WATCHTOWER_NATIVE_SELECTOR"
    previous_selector = os.environ.get(variable)
    os.environ[variable] = f"{selector},!{os.getpid()}" if selector else f"!{os.getpid()}"
    mitmproxy_linux.executable_path = lambda: helper
    try:
        yield
    finally:
        mitmproxy_linux.executable_path = original
        if previous_selector is None:
            os.environ.pop(variable, None)
        else:
            os.environ[variable] = previous_selector
