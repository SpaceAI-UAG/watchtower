"""Real processes and network traffic. No provider accounts or paid API calls."""

import asyncio
import contextlib
import errno
import ipaddress
import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from watchtower.credentials import Identity
from watchtower.events import read_events

pytestmark = pytest.mark.integration
SECRET = "dummy-credential-integration-only-987654"
PROMPT = "PRIVATE-PROMPT-MUST-NOT-BE-PERSISTED"
SSE = b'data: {"choices":[{"delta":{"content":"hello"}}]}\n\ndata: [DONE]\n\n'


def unused_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def certificates(directory):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Watchtower test only")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(UTC) - timedelta(minutes=5))
        .not_valid_after(datetime.now(UTC) + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("localhost"),
                    x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                ]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_path = directory / "upstream.pem"
    key_path = directory / "upstream-key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    key_path.chmod(0o600)
    return cert_path, key_path


class PreferHTTP2(ssl.SSLContext):
    def set_alpn_protocols(self, protocols):
        return super().set_alpn_protocols(sorted(protocols, key=lambda p: p != "h2"))


def response_status(path):
    parameters = parse_qs(urlsplit(path).query)
    return int(parameters.get("test_status", ["200"])[0])


def stream_response(path):
    return path.endswith("/stream") or parse_qs(urlsplit(path).query).get("test_stream") == ["1"]


class Upstream(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    received = []

    def handle(self):
        if (
            not isinstance(self.request, ssl.SSLSocket)
            or self.request.selected_alpn_protocol() != "h2"
        ):
            try:
                return super().handle()
            except OSError:
                return
        from h2.config import H2Configuration
        from h2.connection import H2Connection
        from h2.events import DataReceived, RequestReceived, StreamEnded

        connection = H2Connection(
            config=H2Configuration(client_side=False, header_encoding="utf-8")
        )
        connection.initiate_connection()
        self.request.sendall(connection.data_to_send())
        requests = {}
        self.request.settimeout(8)
        try:
            while data := self.request.recv(65536):
                for event in connection.receive_data(data):
                    if isinstance(event, RequestReceived):
                        requests[event.stream_id] = (dict(event.headers), bytearray())
                    elif isinstance(event, DataReceived):
                        requests[event.stream_id][1].extend(event.data)
                        connection.acknowledge_received_data(
                            event.flow_controlled_length, event.stream_id
                        )
                    elif isinstance(event, StreamEnded):
                        headers, body = requests.pop(event.stream_id)
                        path = headers[":path"]
                        self.received.append(
                            (
                                path,
                                {key.title(): value for key, value in headers.items()},
                                bytes(body),
                            )
                        )
                        payload = SSE if stream_response(path) else b'{"ok":true}'
                        connection.send_headers(
                            event.stream_id,
                            [
                                (":status", str(response_status(path))),
                                ("content-length", str(len(payload))),
                                (
                                    "content-type",
                                    "text/event-stream"
                                    if stream_response(path)
                                    else "application/json",
                                ),
                            ],
                        )
                        connection.send_data(event.stream_id, payload, end_stream=True)
                output = connection.data_to_send()
                if output:
                    self.request.sendall(output)
        except (OSError, TimeoutError):
            return

    def log_message(self, *args):
        pass

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        self.received.append((self.path, dict(self.headers), body))
        if self.path.endswith("/slow-stream"):
            payload = SSE * 1000
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            try:
                for offset in range(0, len(payload), 512):
                    self.wfile.write(payload[offset : offset + 512])
                    self.wfile.flush()
                    time.sleep(0.01)
            except OSError:
                pass
            return
        if stream_response(self.path):
            payload = SSE
            content_type = "text/event-stream"
        else:
            payload = b'{"ok":true}'
            content_type = "application/json"
        self.send_response(response_status(self.path))
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        # Separate writes exercise streaming and HTTP/2 downstream framing.
        middle = len(payload) // 2
        self.wfile.write(payload[:middle])
        self.wfile.flush()
        time.sleep(0.01)
        self.wfile.write(payload[middle:])
        self.wfile.flush()


@pytest.fixture(scope="module")
def state():
    with tempfile.TemporaryDirectory(prefix="wt-", dir="/tmp") as directory:
        from pathlib import Path

        yield Path(directory)


@pytest.fixture(scope="module")
def upstream(state):
    cert, key = certificates(state)
    http = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
    https = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, key)
    tls.set_alpn_protocols(["h2", "http/1.1"])
    https.socket = tls.wrap_socket(https.socket, server_side=True)
    threads = [
        threading.Thread(target=server.serve_forever, daemon=True) for server in (http, https)
    ]
    for thread in threads:
        thread.start()
    try:
        yield http, https, cert
    finally:
        for server in (http, https):
            server.shutdown()
            server.server_close()
        for thread in threads:
            thread.join(timeout=3)


@pytest.fixture(scope="module")
def ipv6_upstream():
    class IPv6Server(ThreadingHTTPServer):
        address_family = socket.AF_INET6

    try:
        server = IPv6Server(("::1", 0), Upstream)
    except OSError as exc:
        if exc.errno not in {errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT}:
            raise
        yield None
        return
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


@pytest.fixture(scope="module")
def proxy(state, upstream, ipv6_upstream):
    http, https, cert = upstream
    port = unused_port()
    origins = [
        f"127.0.0.1:{http.server_port}",
        f"localhost:{https.server_port}",
    ]
    if ipv6_upstream:
        origins.append(f"[::1]:{ipv6_upstream.server_port}")
    config_path = state / "config.toml"
    event_state = state / "agent"
    event_state.mkdir(mode=0o700)
    config_path.write_text(
        f"state_dir = {json.dumps(str(event_state))}\n"
        f"listen_port = {port}\n"
        f"inspection_endpoints = {json.dumps(origins)}\n"
        f"upstream_ca = {json.dumps(str(cert))}\n"
        f"validator_socket = {json.dumps(str(state / 'absent.sock'))}\n"
        "sensor_interval = 0.1\n"
    )
    mode = os.environ.get("WATCHTOWER_CAPTURE_MODE", "explicit")
    command = [
        sys.executable,
        "-m",
        "watchtower.cli",
        "--config",
        str(config_path),
        "run",
        "--mode",
        mode,
    ]
    if mode == "local":
        # Capture only the test process; do not redirect unrelated workstation traffic.
        command.extend(["--selector", str(os.getpid())])
    log_path = state / "agent.log"
    with log_path.open("w") as log:
        process = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=log,
        )
        try:
            deadline = time.monotonic() + 25
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    pytest.fail("agent exited before capture_ready: " + log_path.read_text())
                if "capture_ready" in log_path.read_text():
                    break
                time.sleep(0.05)
            else:
                pytest.fail("capture not ready (platform authorization may be pending)")
            agent_ca = event_state / "mitmproxy" / "mitmproxy-ca-cert.pem"
            context = PreferHTTP2(ssl.PROTOCOL_TLS_CLIENT)
            context.load_verify_locations(cafile=str(agent_ca))
            # Direct local-mode traffic may be passed through, so trust the test upstream too.
            context.load_verify_locations(cafile=str(cert))
            with httpx.Client(
                proxy=f"http://127.0.0.1:{port}" if mode == "explicit" else None,
                verify=context,
                http2=True,
                timeout=5,
                trust_env=False,
            ) as client:
                yield client, http, https, event_state, log_path, mode
        finally:
            process.terminate()
            try:
                process.wait(timeout=8)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=3)
            if mode == "local" and "capture_ready" in log_path.read_text():
                assert process.returncode == 0, log_path.read_text()
                with httpx.Client(timeout=5, trust_env=False) as direct:
                    assert (
                        direct.get(f"http://127.0.0.1:{http.server_port}/health").status_code == 200
                    )


def wait_events(directory, predicate):
    path = directory / "events.jsonl"
    deadline = time.monotonic() + 4
    while time.monotonic() < deadline:
        with contextlib.suppress(FileNotFoundError):
            records = list(read_events(path))
            if predicate(records):
                return records
        time.sleep(0.03)
    pytest.fail("expected observation not recorded")


def wait_validation(directory, request):
    def matches(row):
        return row["event_type"] == "validation" and row["flow_id"] == request["flow_id"]

    return next(
        row for row in wait_events(directory, lambda rows: any(map(matches, rows))) if matches(row)
    )


def test_https_http2_credentials_and_private_events(proxy):
    client, _, https, directory, log_path, mode = proxy
    response = client.post(
        f"https://localhost:{https.server_port}/custom/api/v1/chat/completions",
        headers={"Authorization": f"Bearer {SECRET}"},
        json={"model": "xai/grok", "messages": [{"role": "user", "content": PROMPT}]},
    )
    assert response.status_code == 200
    if mode == "explicit":
        assert response.http_version == "HTTP/2"
    records = wait_events(
        directory,
        lambda rows: any(
            row["event_type"] == "request" and row["model"] == "xai/grok" for row in rows
        ),
    )
    event = next(
        row for row in records if row["event_type"] == "request" and row["model"] == "xai/grok"
    )
    assert event["endpoint"]["provider"] is None
    assert event["endpoint"]["host"] == "localhost"
    assert event["protocol"] == "openai"
    if mode == "local":
        assert event["process"]["pid"] == os.getpid()
        assert event["process"]["started_at"] is not None
        assert event["process"]["attribution"] in {"native_redirector", "socket_snapshot"}
    assert event["ai_classification"] == "recognized"
    assert event["credentials"][0]["fingerprint"].startswith("hmac-sha256:")
    assert event["credentials"][0]["validation"]["reason"] == "validation_pending"
    result = wait_validation(directory, event)["credentials"][0]["validation"]
    assert result["validity"] == "error"
    assert result["authorization"] == "unknown"
    assert SECRET not in (directory / "events.jsonl").read_text() + log_path.read_text()
    assert PROMPT not in (directory / "events.jsonl").read_text() + log_path.read_text()
    # Authorization and request bodies must reach the upstream unchanged.
    path, headers, body = Upstream.received[-1]
    assert headers["Authorization"] == f"Bearer {SECRET}"
    assert json.loads(body)["messages"][0]["content"] == PROMPT


def test_local_unauthenticated_api_and_streaming_passthrough(proxy):
    client, http, _, directory, _, _ = proxy
    response = client.post(
        f"http://127.0.0.1:{http.server_port}/api/generate",
        json={"model": "local-model", "prompt": PROMPT},
    )
    assert response.status_code == 200
    records = wait_events(
        directory,
        lambda rows: any(
            row["event_type"] == "request" and row["model"] == "local-model" for row in rows
        ),
    )
    event = next(
        row for row in records if row["event_type"] == "request" and row["model"] == "local-model"
    )
    assert event["endpoint"]["scope"] == "loopback"
    assert event["protocol"] == "ollama"
    assert event["credentials"] == []
    with client.stream(
        "POST", f"http://127.0.0.1:{http.server_port}/stream", json={"anything": "ordinary"}
    ) as stream:
        assert b"".join(stream.iter_bytes()) == SSE
    records = wait_events(
        directory,
        lambda rows: any(
            row["event_type"] == "response" and row["response_bytes"] == len(SSE) for row in rows
        ),
    )
    assert any(row["response_streamed"] for row in records if row["event_type"] == "response")


def test_query_key_not_written_in_url_or_errors(proxy):
    client, http, _, directory, log_path, _ = proxy
    response = client.post(
        f"http://127.0.0.1:{http.server_port}/v1beta/models/gemini:generateContent",
        params={"key": SECRET},
        json={"contents": [{"parts": [{"text": PROMPT}]}]},
    )
    assert response.status_code == 200
    records = wait_events(
        directory,
        lambda rows: any(
            row["event_type"] == "request" and row["protocol"] == "gemini" for row in rows
        ),
    )
    event = next(
        row for row in records if row["event_type"] == "request" and row["protocol"] == "gemini"
    )
    assert event["credentials"][0]["location"] == "query:key"
    assert SECRET not in (directory / "events.jsonl").read_text() + log_path.read_text()


def test_large_request_is_forwarded_without_unbounded_capture(proxy):
    client, http, _, directory, _, _ = proxy
    response = client.post(
        f"http://127.0.0.1:{http.server_port}/v1/responses",
        headers={"x-api-key": SECRET},
        json={"model": "large-model", "input": "a" * 100000},
    )
    assert response.status_code == 200
    records = wait_events(
        directory,
        lambda rows: any(
            row["event_type"] == "request" and row["capture_issue"] == "request_body_limit"
            for row in rows
        ),
    )
    event = next(row for row in records if row["capture_issue"] == "request_body_limit")
    assert event["visibility"] == "partial"
    assert event["credentials"][0]["location"] == "header:x-api-key"
    assert len(json.loads(Upstream.received[-1][2])["input"]) == 100000


@pytest.mark.parametrize(
    "path,payload,headers,protocol,model",
    [
        (
            "/v1/messages",
            {"model": "anthropic-fake-model", "messages": []},
            {"x-api-key": "dummy-anthropic-key-123"},
            "anthropic",
            "anthropic-fake-model",
        ),
        (
            "/custom/v1/responses",
            {"model": "response-fake-model", "input": "test"},
            {"Authorization": "Bearer dummy-response-key-123"},
            "openai",
            "response-fake-model",
        ),
        (
            "/v1/embeddings",
            {"model": "embedding-fake-model", "input": ["test"]},
            {"api-key": "dummy-embedding-key-123"},
            "openai",
            "embedding-fake-model",
        ),
        (
            "/v1beta/models/gemini-fake-model:generateContent",
            {"contents": []},
            {"x-goog-api-key": "dummy-google-key-123"},
            "gemini",
            "gemini-fake-model",
        ),
        (
            "/api/chat",
            {"model": "ollama-fake-model", "messages": []},
            {},
            "ollama",
            "ollama-fake-model",
        ),
    ],
)
def test_fake_provider_protocols_on_arbitrary_endpoint(
    proxy, path, payload, headers, protocol, model
):
    client, server, _, directory, log_path, _ = proxy
    response = client.post(
        f"http://127.0.0.1:{server.server_port}" + path, headers=headers, json=payload
    )
    assert response.status_code == 200
    records = wait_events(
        directory,
        lambda rows: any(row["event_type"] == "request" and row["model"] == model for row in rows),
    )
    event = next(row for row in records if row["event_type"] == "request" and row["model"] == model)
    assert event["protocol"] == protocol
    assert event["ai_classification"] == "recognized"
    public = (directory / "events.jsonl").read_text() + log_path.read_text()
    for value in headers.values():
        assert value.removeprefix("Bearer ") not in public


def test_parallel_http2_requests_keep_each_fake_key_with_its_own_model(proxy):
    from statistics import quantiles

    _, _, server, directory, log_path, mode = proxy
    count = int(os.environ.get("WATCHTOWER_STRESS_REQUESTS", "200"))
    assert 20 <= count <= 2000
    keys = [f"dummy-stress-key-{index:04d}-never-valid" for index in range(count)]
    identity = Identity(directory)

    async def workload():
        settings = tomllib.loads((directory.parent / "config.toml").read_text())
        context = PreferHTTP2(ssl.PROTOCOL_TLS_CLIENT)
        context.load_verify_locations(cafile=str(directory / "mitmproxy" / "mitmproxy-ca-cert.pem"))
        proxy_url = f"http://127.0.0.1:{settings['listen_port']}" if mode == "explicit" else None
        gate = asyncio.Semaphore(16)
        async with httpx.AsyncClient(
            proxy=proxy_url,
            verify=context,
            http2=True,
            timeout=10,
            trust_env=False,
            limits=httpx.Limits(max_connections=1),
        ) as client:

            async def send(index):
                async with gate:
                    started = time.monotonic()
                    result = await client.post(
                        f"https://localhost:{server.server_port}/v1/chat/completions",
                        headers={"Authorization": "Bearer " + keys[index]},
                        json={"model": f"stress-model-{index}", "messages": []},
                    )
                    assert result.status_code == 200
                    assert result.http_version == "HTTP/2"
                    return time.monotonic() - started

            return await asyncio.gather(*(send(index) for index in range(count)))

    started = time.monotonic()
    durations = asyncio.run(workload())
    elapsed = time.monotonic() - started
    records = wait_events(
        directory,
        lambda rows: (
            len(
                [
                    row
                    for row in rows
                    if row["event_type"] == "request"
                    and (row["model"] or "").startswith("stress-model-")
                ]
            )
            >= count
        ),
    )
    requests = [
        row
        for row in records
        if row["event_type"] == "request" and (row["model"] or "").startswith("stress-model-")
    ]
    assert len({row["flow_id"] for row in requests}) == count
    for row in requests:
        index = int(row["model"].removeprefix("stress-model-"))
        assert row["credentials"][0]["fingerprint"] == identity.fingerprint(keys[index])
    public = (directory / "events.jsonl").read_text() + log_path.read_text()
    assert "dummy-stress-key-" not in public
    print(
        f"stress requests={count} concurrency=16 elapsed={elapsed:.3f}s "
        f"p95={quantiles(durations, n=100)[94]:.3f}s"
    )


@contextlib.contextmanager
def fault_validator(directory):
    import socketserver

    path = directory.parent / "absent.sock"
    identity = Identity(directory)
    expected = {
        identity.fingerprint(f"dummy-validator:{mode}"): mode
        for mode in ("allow", "deny", "invalid", "malformed", "mismatch", "drop", "slow")
    }

    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            payload = json.loads(self.rfile.readline(32768))
            self.server.received.append(payload)
            mode = expected.get(payload["credential_fingerprint"], "unknown")
            response = {
                "request_id": payload["request_id"],
                "validity": "valid",
                "authorization": "allowed",
                "reason": "fake_test_result",
                "ttl_seconds": 0,
            }
            if mode == "deny":
                response["authorization"] = "denied"
            elif mode == "invalid":
                response.update(validity="invalid", authorization="denied")
            elif mode == "mismatch":
                response["request_id"] = "wrong-id"
            elif mode == "drop":
                return
            elif mode == "slow":
                time.sleep(2)
            try:
                self.wfile.write(
                    b"not-json\n" if mode == "malformed" else json.dumps(response).encode() + b"\n"
                )
            except OSError:
                pass

    class Server(socketserver.ThreadingUnixStreamServer):
        daemon_threads = True
        block_on_close = False

    service = Server(str(path), Handler)
    service.received = []
    path.chmod(0o600)
    thread = threading.Thread(target=service.serve_forever, daemon=True)
    thread.start()
    try:
        yield service
    finally:
        service.shutdown()
        service.server_close()
        path.unlink(missing_ok=True)
        thread.join(timeout=3)


@pytest.mark.parametrize(
    "mode,validity,authorization",
    [
        ("allow", "valid", "allowed"),
        ("deny", "valid", "denied"),
        ("invalid", "invalid", "denied"),
        ("malformed", "error", "unknown"),
        ("mismatch", "error", "unknown"),
        ("drop", "error", "unknown"),
    ],
)
def test_real_proxy_with_fake_validator_faults(proxy, mode, validity, authorization):
    client, upstream, _, directory, log_path, _ = proxy
    with fault_validator(directory) as validator:
        response = client.post(
            f"http://127.0.0.1:{upstream.server_port}/v1/responses",
            headers={"Authorization": f"Bearer dummy-validator:{mode}"},
            json={"model": f"validator-model-{mode}", "input": PROMPT},
        )
        assert response.status_code == 200
        rows = wait_events(
            directory,
            lambda rows: any(
                row["event_type"] == "request" and row["model"] == f"validator-model-{mode}"
                for row in rows
            ),
        )
        event = next(
            row
            for row in rows
            if row["event_type"] == "request" and row["model"] == f"validator-model-{mode}"
        )
        assert event["credentials"][0]["validation"]["authorization"] == "unknown"
        result = wait_validation(directory, event)["credentials"][0]["validation"]
        assert result["validity"] == validity
        assert result["authorization"] == authorization
        observed = Identity(directory).fingerprint(f"dummy-validator:{mode}")
        assert any(row["credential_fingerprint"] == observed for row in validator.received)
        assert f"dummy-validator:{mode}" not in json.dumps(validator.received)
        assert "dummy-validator:" not in (directory / "events.jsonl").read_text()
        assert "dummy-validator:" not in log_path.read_text()


def test_slow_validator_does_not_hold_up_network_requests(proxy):
    client, upstream, _, directory, _, _ = proxy
    with fault_validator(directory):
        started = time.monotonic()
        response = client.post(
            f"http://127.0.0.1:{upstream.server_port}/v1/responses",
            headers={"Authorization": "Bearer dummy-validator:slow"},
            json={"model": "slow-validator-model", "input": PROMPT},
        )
        elapsed = time.monotonic() - started
        assert response.status_code == 200
        assert elapsed < 0.9, "network traffic waited for the 1s validator timeout"
        rows = wait_events(
            directory,
            lambda rows: any(
                row["event_type"] == "request" and row["model"] == "slow-validator-model"
                for row in rows
            ),
        )
        event = next(
            row
            for row in rows
            if row["event_type"] == "request" and row["model"] == "slow-validator-model"
        )
        assert event["credentials"][0]["validation"]["reason"] == "validation_pending"
        assert wait_validation(directory, event)["credentials"][0]["validation"]["reason"] == (
            "validator_timeout"
        )


def test_unrelated_bearer_is_not_submitted_to_ai_validator(proxy):
    client, upstream, _, directory, _, _ = proxy
    with fault_validator(directory) as validator:
        response = client.post(
            f"http://127.0.0.1:{upstream.server_port}/ordinary/upload",
            headers={"Authorization": "Bearer dummy-non-ai-secret"},
            json={"ordinary": "document"},
        )
        assert response.status_code == 200
        time.sleep(0.1)
        assert validator.received == []


@pytest.mark.parametrize("prompt_size", [0, 8192])
def test_ipv6_loopback_without_credentials(proxy, ipv6_upstream, prompt_size):
    if ipv6_upstream is None:
        pytest.skip("IPv6 loopback is unavailable on this host")
    _, _, _, directory, _, _ = proxy
    server = ipv6_upstream
    # httpcore 1.0.9 emits an invalid absolute IPv6 URI in explicit-proxy mode.
    # A standard-library client sends the required bracketed authority correctly.
    import http.client

    mode = proxy[-1]
    settings = tomllib.loads((directory.parent / "config.toml").read_text())
    connection = http.client.HTTPConnection(
        "127.0.0.1" if mode == "explicit" else "::1",
        settings["listen_port"] if mode == "explicit" else server.server_port,
        timeout=5,
    )
    target = f"http://[::1]:{server.server_port}/api/chat" if mode == "explicit" else "/api/chat"
    model = f"ipv6-local-model-{prompt_size}"
    try:
        connection.request(
            "POST",
            target,
            json.dumps(
                {"model": model, "messages": [{"role": "user", "content": "x" * prompt_size}]}
            ),
            {"Host": f"[::1]:{server.server_port}", "Content-Type": "application/json"},
        )
        response = connection.getresponse()
        assert response.status == 200
        if mode == "local":
            assert connection.sock.getpeername()[0] == "::1"
        response.read()
    finally:
        connection.close()
    rows = wait_events(
        directory,
        lambda rows: any(row["event_type"] == "request" and row["model"] == model for row in rows),
    )
    event = next(row for row in rows if row["event_type"] == "request" and row["model"] == model)
    assert event["endpoint"]["scope"] == "loopback"
    assert event["endpoint"]["host"] == "::1"
    assert event["credentials"] == []


def test_failed_client_trust_is_visible_and_next_request_still_works(proxy):
    client, http_server, https_server, directory, _, mode = proxy
    settings = tomllib.loads((directory.parent / "config.toml").read_text())
    context = ssl.create_default_context(cafile=str(directory.parent / "upstream.pem"))
    with httpx.Client(
        proxy=f"http://127.0.0.1:{settings['listen_port']}" if mode == "explicit" else None,
        verify=context,
        timeout=5,
        trust_env=False,
    ) as untrusted:
        with pytest.raises(httpx.TransportError):
            untrusted.get(f"https://localhost:{https_server.server_port}/health")
    wait_events(
        directory, lambda rows: any(row["capture_issue"] == "client_tls_failed" for row in rows)
    )
    response = client.post(
        f"http://127.0.0.1:{http_server.server_port}/api/generate",
        json={"model": "after-tls-failure-model", "prompt": "still works"},
    )
    assert response.status_code == 200


def test_cancelled_response_does_not_break_next_request(proxy):
    client, server, _, directory, _, _ = proxy
    with client.stream(
        "POST", f"http://127.0.0.1:{server.server_port}/slow-stream", json={}
    ) as response:
        assert next(response.iter_bytes())
    response = client.post(
        f"http://127.0.0.1:{server.server_port}/api/generate",
        json={"model": "after-cancellation-model", "prompt": "still works"},
    )
    assert response.status_code == 200
    wait_events(
        directory,
        lambda rows: any(
            row["event_type"] == "request" and row["model"] == "after-cancellation-model"
            for row in rows
        ),
    )


def test_second_agent_cannot_open_same_private_state(proxy):
    _, _, _, directory, _, _ = proxy
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "watchtower.cli",
            "--config",
            str(directory.parent / "config.toml"),
            "run",
            "--mode",
            "explicit",
        ],
        capture_output=True,
        text=True,
        timeout=5,
    )
    assert result.returncode == 1
    assert "ValueError" in result.stderr
