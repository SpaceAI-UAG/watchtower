"""Foreground CLI. System trust and service installation are explicit operations."""

import argparse
import asyncio
import contextlib
import importlib.metadata
import json
import logging
import os
import platform
import signal
import sys
from pathlib import Path

from watchtower.config import Config, private_file
from watchtower.credentials import Identity


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(prog="watchtower")
    root.add_argument("--config", type=Path, help="TOML configuration")
    commands = root.add_subparsers(dest="command", required=True)
    doctor = commands.add_parser("doctor", help="Report readiness without changing system trust")
    doctor.add_argument("--json", action="store_true")
    run = commands.add_parser("run", help="Observe traffic in the foreground")
    run.add_argument("--mode", choices=["explicit", "local"], default="explicit")
    run.add_argument("--selector", help="Local capture process selector; defaults to all")
    commands.add_parser("init", help="Initialize private local state (no system trust changes)")
    commands.add_parser("fingerprint", help="Read an enrolled key privately and print its HMAC")
    events = commands.add_parser("events", help="Print recorded, sanitized events")
    events.add_argument("--limit", type=int, default=20)
    sensor = commands.add_parser("sensor", help="Serve process/socket metadata, optionally as root")
    sensor.add_argument("--socket", type=Path, required=True)
    sensor.add_argument("--client-uid", type=int, default=os.getuid())
    mock = commands.add_parser("mock-validator", help="Test IPC; always returns unverified")
    mock.add_argument("--socket", type=Path, required=True)
    return root


async def run_agent(config: Config, mode: str, selector: str | None):
    # One writer per state directory; native interception must not be duplicated accidentally.
    import fcntl

    Identity(config.state_dir)
    lock_fd = private_file(config.state_dir / "run.lock", append=True)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(lock_fd)
        raise ValueError("agent_already_running") from None
    try:
        if mode == "local" and sys.platform == "linux":
            from watchtower.linux_capture import linux_redirector

            with linux_redirector(selector or config.capture_selector):
                await _run_capture(config, mode, selector)
        else:
            await _run_capture(config, mode, selector)
    finally:
        os.close(lock_fd)


async def _run_capture(config: Config, mode: str, selector: str | None):
    from mitmproxy import options
    from mitmproxy.tools.dump import DumpMaster

    from watchtower.capture import Capture
    from watchtower.engine import Engine

    engine = Engine(config)
    selected = selector or config.capture_selector
    mode_spec = "regular" if mode == "explicit" else ("local:" + selected if selected else "local")
    opts = options.Options(
        mode=[mode_spec],
        listen_host=config.listen_host,
        listen_port=config.listen_port,
        confdir=str(config.state_dir / "mitmproxy"),
        ssl_insecure=False,
        allow_hosts=config.inspection_patterns(),
        ignore_hosts=config.ignore_hosts,
    )
    master = DumpMaster(opts, with_termlog=False, with_dumper=False)
    # Preserve error levels for mitmproxy startup checks, but strip raw log payloads.
    previous_factory = logging.getLogRecordFactory()

    def safe_record(*args, **kwargs):
        record = previous_factory(*args, **kwargs)
        record.msg = (
            f"watchtower: transport diagnostic ({record.name}:{record.funcName}:{record.lineno})"
        )
        record.args = ()
        record.exc_info = None
        record.exc_text = None
        record.stack_info = None
        return record

    logging.setLogRecordFactory(safe_record)
    error_output = logging.StreamHandler(sys.stderr)
    error_output.setLevel(logging.ERROR)
    logging.getLogger().addHandler(error_output)
    if config.upstream_ca:
        master.options.update(ssl_verify_upstream_trusted_ca=str(config.upstream_ca))
    master.options.update(
        connection_strategy="lazy",
        stream_large_bodies="1",
    )
    master.addons.add(Capture(engine))
    loop = asyncio.get_running_loop()
    previous_exception_handler = loop.get_exception_handler()

    def safe_async_error(event_loop, context):
        print("watchtower: background_task_failed", file=sys.stderr)
        engine.submit(engine.event("diagnostic", capture_issue="background_task_failed"))

    loop.set_exception_handler(safe_async_error)
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, master.shutdown)
    await engine.start()
    try:
        print(
            f"watchtower: starting {mode} capture; events={config.event_file}",
            file=sys.stderr,
            flush=True,
        )
        await master.run()
    finally:
        try:
            await _stop_proxy(master, mode)
        finally:
            try:
                await engine.close()
            finally:
                loop.set_exception_handler(previous_exception_handler)
                logging.getLogger().removeHandler(error_output)
                logging.setLogRecordFactory(previous_factory)
                for sig in (signal.SIGINT, signal.SIGTERM):
                    loop.remove_signal_handler(sig)


async def _stop_proxy(master, mode: str):
    try:
        proxy = master.addons.get("proxyserver")
        if proxy:
            await proxy.servers.update([])
    finally:
        if mode == "local" and sys.platform == "linux":
            await _close_linux_redirector()


async def _close_linux_redirector():
    # mitmproxy 12.3.1 stops interception but caches the Rust server. Close it while
    # the event loop can still service callbacks from the redirector.
    from mitmproxy.proxy.mode_servers import LocalRedirectorInstance

    redirector = LocalRedirectorInstance._server
    if redirector is not None:
        redirector.close()
        await redirector.wait_closed()
        LocalRedirectorInstance._server = None
    LocalRedirectorInstance._instance = None


async def _run_sensor(path: Path, limit: int, client_uid: int):
    from watchtower.platforms import serve_sensor

    loop = asyncio.get_running_loop()
    sensor = asyncio.create_task(serve_sensor(path, limit, client_uid))
    loop.add_signal_handler(signal.SIGTERM, sensor.cancel)
    try:
        with contextlib.suppress(asyncio.CancelledError):
            await sensor
    finally:
        loop.remove_signal_handler(signal.SIGTERM)


async def doctor(config: Config) -> dict:
    from watchtower.platforms import Sensor
    from watchtower.validation import check_socket

    sensor = Sensor(config.sensor_socket, config.sensor_max_connections)
    await sensor.refresh()
    version = importlib.metadata.version("mitmproxy")
    cert = config.state_dir / "mitmproxy" / "mitmproxy-ca-cert.pem"
    validator = "not_configured"
    if config.validator_socket:
        try:
            check_socket(config.validator_socket)
        except (OSError, ValueError):
            validator = "unavailable_or_unsafe"
        else:
            validator = "socket_present_protocol_not_checked"
    return {
        "platform": platform.system(),
        "architecture": platform.machine(),
        "python": platform.python_version(),
        "mitmproxy": version,
        "state_initialized": (config.state_dir / "identity.json").is_file(),
        "ca_certificate_created": cert.is_file(),
        "ca_trust": "not_verified_per_application",
        "inspection_scope": config.inspection_scope,
        "database_enabled": config.database_enabled,
        "database_file": str(config.database_file) if config.database_enabled else None,
        "store_raw": config.store_raw,
        "inspection_endpoints": config.inspection_endpoints,
        "socket_discovery": sensor.issue or "available",
        "validator": validator,
        "system_capture": "requires_live_probe",
        "limitations": [
            "TLS pinning and private trust stores may prevent HTTPS inspection",
            "HTTP/3, bridged containers and loopback require platform coverage probes",
            "socket discovery uses snapshots and can miss short connections",
            "in-process inference and remote intermediary hops are not visible",
        ],
    }


def main():
    args = parser().parse_args()
    try:
        config = Config.load(args.config)
        if args.command == "init":
            identity = Identity(config.state_dir)
            print(json.dumps({"device_id": identity.device_id, "state_dir": str(config.state_dir)}))
        elif args.command == "fingerprint":
            import getpass

            if not sys.stdin.isatty():
                raise ValueError("fingerprint_requires_interactive_terminal")
            secret = getpass.getpass("Enrolled API key: ")
            if not secret:
                raise ValueError("empty_key")
            print(Identity(config.state_dir).fingerprint(secret))
        elif args.command == "doctor":
            report = asyncio.run(doctor(config))
            if args.json:
                print(json.dumps(report, indent=2))
            else:
                for key, value in report.items():
                    print(f"{key}: {value}")
        elif args.command == "run":
            if config.listen_host not in {"127.0.0.1", "::1", "localhost"}:
                raise ValueError("proxy_must_listen_on_loopback")
            asyncio.run(run_agent(config, args.mode, args.selector))
        elif args.command == "events":
            from collections import deque

            from watchtower.events import read_events

            for event in deque(read_events(config.event_file), maxlen=max(0, args.limit)):
                print(json.dumps(event))
        elif args.command == "mock-validator":
            from watchtower.validation import mock_server

            asyncio.run(mock_server(args.socket.expanduser().resolve()))
        elif args.command == "sensor":
            asyncio.run(
                _run_sensor(
                    args.socket.expanduser(),
                    config.sensor_max_connections,
                    args.client_uid,
                )
            )
    except KeyboardInterrupt:
        pass
    except Exception as exc:
        # Never echo third-party exceptions: they may include credentials or full URLs.
        print(f"watchtower: operation_failed ({type(exc).__name__}); run doctor", file=sys.stderr)
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
