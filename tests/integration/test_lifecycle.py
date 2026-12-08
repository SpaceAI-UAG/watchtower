"""Shutdown and backlog regressions using real processes and disposable local servers."""

import contextlib
import json
import os
import signal
import socketserver
import ssl
import subprocess
import sys
import threading
import time

import httpx
import pytest
from test_proxy import PROMPT, SECRET, PreferHTTP2, unused_port, wait_events
from test_proxy import state as state
from test_proxy import upstream as upstream

from watchtower.credentials import Identity
from watchtower.events import read_events

pytestmark = pytest.mark.integration


@contextlib.contextmanager
def running_agent(state, upstream, *, selector=None, **settings):
    http, https, cert = upstream
    directory = state / "lifecycle-agent"
    port = unused_port()
    configuration = {
        "state_dir": str(directory),
        "listen_port": port,
        "inspection_endpoints": [f"127.0.0.1:{http.server_port}", f"localhost:{https.server_port}"],
        "upstream_ca": str(cert),
        **settings,
    }
    config = state / "lifecycle.toml"
    config.write_text(
        "".join(f"{key} = {json.dumps(value)}\n" for key, value in configuration.items())
    )
    mode = os.environ.get("WATCHTOWER_CAPTURE_MODE", "explicit")
    command = [
        sys.executable,
        "-m",
        "watchtower.cli",
        "--config",
        str(config),
        "run",
        "--mode",
        mode,
    ]
    if mode == "local":
        command.extend(["--selector", selector or str(os.getpid())])
    log_path = state / "lifecycle.log"
    with log_path.open("w") as log:
        process = subprocess.Popen(command, stdout=log, stderr=log, stdin=subprocess.DEVNULL)
        try:
            deadline = time.monotonic() + 25
            while "capture_ready" not in log_path.read_text():
                assert process.poll() is None, log_path.read_text()
                assert time.monotonic() < deadline, "capture_ready timed out"
                time.sleep(0.02)
            context = PreferHTTP2(ssl.PROTOCOL_TLS_CLIENT)
            context.load_verify_locations(cafile=str(directory / "mitmproxy/mitmproxy-ca-cert.pem"))
            context.load_verify_locations(cafile=str(cert))
            client_settings = dict(
                proxy=f"http://127.0.0.1:{port}" if mode == "explicit" else None,
                verify=context,
                http2=True,
                trust_env=False,
                timeout=5,
            )
            with httpx.Client(**client_settings) as client:
                yield process, client, directory
        finally:
            if process.poll() is None:
                process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=3)
                pytest.fail("agent did not stop within 10 seconds")
            assert process.returncode == 0, log_path.read_text()
    public = (directory / "events.jsonl").read_text() + log_path.read_text()
    assert SECRET not in public
    assert PROMPT not in public


@pytest.mark.parametrize("scope", ["endpoints", "all"])
def test_repeated_shutdown_during_response_and_restart_preserves_identity(state, upstream, scope):
    cycles = int(os.environ.get("WATCHTOWER_SHUTDOWN_CYCLES", "3"))
    assert 1 <= cycles <= 100
    http, https, cert = upstream
    for index in range(cycles):
        model = f"shutdown-{scope}-model-{index}"
        with running_agent(state, upstream, inspection_scope=scope) as (process, client, directory):
            response = client.post(
                f"https://localhost:{https.server_port}/v1/chat/completions",
                headers={"Authorization": f"Bearer {SECRET}"},
                json={"model": model, "messages": [{"role": "user", "content": PROMPT}]},
            )
            assert response.status_code == 200
            assert response.http_version == "HTTP/2"
            with client.stream(
                "POST", f"http://127.0.0.1:{http.server_port}/slow-stream", json={}
            ) as stream:
                assert next(stream.iter_bytes())
                process.send_signal(signal.SIGTERM if index % 2 == 0 else signal.SIGINT)
                process.wait(timeout=8)
        rows = list(read_events(directory / "events.jsonl"))
        requests = [r for r in rows if r["event_type"] == "request" and r["model"] == model]
        assert len(requests) == 1, f"cycle={index} successful request was not observed"
        assert requests[0]["credentials"][0]["fingerprint"] == Identity(directory).fingerprint(
            SECRET
        )
        assert rows[-1]["event_type"] == "diagnostic"
        assert "shutdown_dropped=0;sink_failures=0" in rows[-1]["detail"]
        with httpx.Client(
            verify=ssl.create_default_context(cafile=str(cert)), trust_env=False
        ) as direct:
            assert direct.get(f"https://localhost:{https.server_port}/health").status_code == 200
    print(f"shutdown scope={scope} cycles={cycles} clean_exits={cycles} signals=SIGTERM,SIGINT")


@pytest.mark.parametrize("scope", ["endpoints", "all"])
def test_hung_validator_preserves_all_observations_and_has_bounded_shutdown(state, upstream, scope):
    started = threading.Event()
    release = threading.Event()

    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            self.rfile.readline(32768)
            started.set()
            release.wait(timeout=15)

    class Server(socketserver.ThreadingUnixStreamServer):
        daemon_threads = True
        block_on_close = False

    path = state / "hung-validator.sock"
    server = Server(str(path), Handler)
    path.chmod(0o600)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    http, _, _ = upstream
    try:
        with running_agent(
            state,
            upstream,
            inspection_scope=scope,
            validator_socket=str(path),
            validation_timeout=30,
            workers=1,
            queue_size=8,
        ) as (process, client, directory):
            prefix = f"hung-validator-{scope}-model-"
            for index in range(32):
                response = client.post(
                    f"http://127.0.0.1:{http.server_port}/v1/responses",
                    headers={"Authorization": f"Bearer {SECRET}"},
                    json={"model": prefix + str(index), "input": PROMPT},
                )
                assert response.status_code == 200
                if index == 0:
                    assert started.wait(timeout=3)
            rows = wait_events(
                directory,
                lambda rows: (
                    sum(
                        row["event_type"] == "request" and (row["model"] or "").startswith(prefix)
                        for row in rows
                    )
                    == 32
                ),
            )
            requests = [r for r in rows if (r["model"] or "").startswith(prefix)]
            assert {r["model"] for r in requests} == {prefix + str(i) for i in range(32)}
            assert len({r["flow_id"] for r in requests}) == 32
            assert any(
                r["credentials"][0]["validation"]["reason"] == "validation_queue_full"
                for r in requests
            )
            assert not any(r["event_type"] == "validation" for r in rows)
            assert all(
                r["credentials"][0]["validation"]["authorization"] == "unknown" for r in requests
            )
            before = time.monotonic()
            process.terminate()
            process.wait(timeout=7)
            assert time.monotonic() - before < 6
        summary = list(read_events(directory / "events.jsonl"))[-1]["detail"]
        assert "shutdown_dropped=0;sink_failures=0" in summary
        assert "validation_dropped=32" in summary
    finally:
        release.set()
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
        path.unlink(missing_ok=True)


def test_scope_changes_on_restart_preserve_identity_and_apply_to_new_requests(state, upstream):
    http, https, _ = upstream
    expected = []
    for index, scope in enumerate(("all", "endpoints", "all")):
        model = f"scope-transition-{index}"
        with running_agent(
            state,
            upstream,
            inspection_scope=scope,
            inspection_endpoints=[f"127.0.0.1:{http.server_port}"],
        ) as (_, client, directory):
            assert (
                client.post(
                    f"https://localhost:{https.server_port}/v1/responses",
                    headers={"Authorization": "Bearer " + SECRET},
                    json={"model": model, "input": PROMPT},
                ).status_code
                == 200
            )
        if scope == "all":
            expected.append(model)
        rows = list(read_events(directory / "events.jsonl"))
        observed = [
            r
            for r in rows
            if r["event_type"] == "request" and (r["model"] or "").startswith("scope-transition-")
        ]
        assert [r["model"] for r in observed] == expected
        assert all(
            r["credentials"][0]["fingerprint"] == Identity(directory).fingerprint(SECRET)
            for r in observed
        )
