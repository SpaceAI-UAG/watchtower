"""API error, authentication and recovery scenarios against disposable local services."""

import asyncio
import contextlib
import json
import os
import ssl
import threading
import tomllib
from http.server import ThreadingHTTPServer

import httpx
import pytest
from test_lifecycle import running_agent
from test_proxy import (
    PROMPT,
    SECRET,
    Upstream,
    certificates,
    fault_validator,
    wait_events,
    wait_validation,
)
from test_proxy import state as state
from test_proxy import upstream as upstream

from watchtower.credentials import Identity
from watchtower.events import read_events

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module")
def untrusted_upstream(state):
    bad_state = state / "other-ca"
    bad_state.mkdir()
    cert, key = certificates(bad_state)
    server = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, key)
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


@pytest.fixture(scope="module")
def observed_api(state, upstream, untrusted_upstream):
    with running_agent(
        state,
        upstream,
        inspection_scope="all",
        inspection_endpoints=[],
        validator_socket=str(state / "absent.sock"),
    ) as (_, client, directory):
        with fault_validator(directory) as validator:
            yield client, upstream, directory, validator


@pytest.mark.parametrize("status", [401, 403, 429, 500])
def test_upstream_error_preserves_status_and_independent_validation(observed_api, status):
    client, (_, https, _), directory, _ = observed_api
    model = f"upstream-error-{status}"
    response = client.post(
        f"https://localhost:{https.server_port}/v1/responses",
        params={"test_status": status},
        headers={"Authorization": "Bearer " + SECRET},
        json={"model": model, "input": PROMPT},
    )
    assert response.status_code == status
    rows = wait_events(
        directory,
        lambda rows: any(r["event_type"] == "request" and r["model"] == model for r in rows),
    )
    request = next(r for r in rows if r["event_type"] == "request" and r["model"] == model)
    rows = wait_events(
        directory,
        lambda rows: any(
            r["event_type"] == "response" and r["flow_id"] == request["flow_id"] for r in rows
        ),
    )
    response_event = next(
        r for r in rows if r["event_type"] == "response" and r["flow_id"] == request["flow_id"]
    )
    assert response_event["status_code"] == status
    assert request["ai_classification"] == "recognized"
    validation = wait_validation(directory, request)["credentials"][0]["validation"]
    assert validation["validity"] == "valid"
    assert validation["authorization"] == "allowed"


@pytest.mark.parametrize(
    "name,headers,secrets",
    [
        ("no-key", [], []),
        ("mixed-case", [("AUTHORIZATION", "bEaReR  dummy-case-key")], ["dummy-case-key"]),
        ("empty-bearer", [("Authorization", "Bearer")], []),
        (
            "basic-cookie",
            [("Authorization", "Basic ZHVtbXktYmFzaWM="), ("Cookie", "session=dummy-cookie")],
            [],
        ),
        (
            "duplicate",
            [("x-api-key", "dummy-duplicate-key"), ("X-API-KEY", "dummy-duplicate-key")],
            ["dummy-duplicate-key"],
        ),
        ("api-key", [("api-key", "dummy-header-key")], ["dummy-header-key"]),
        ("google-header", [("x-goog-api-key", "dummy-google-key")], ["dummy-google-key"]),
        (
            "multiple",
            [("Authorization", "Bearer dummy-bearer-key"), ("x-api-key", "dummy-secondary-key")],
            ["dummy-bearer-key", "dummy-secondary-key"],
        ),
    ],
)
def test_authentication_headers_preserve_credential_boundaries(
    observed_api, name, headers, secrets
):
    client, (_, https, _), directory, validator = observed_api
    model = "header-case-" + name
    before = len(validator.received)
    assert (
        client.post(
            f"https://localhost:{https.server_port}/v1/responses",
            headers=headers,
            json={"model": model, "input": PROMPT},
        ).status_code
        == 200
    )
    rows = wait_events(
        directory,
        lambda rows: any(r["event_type"] == "request" and r["model"] == model for r in rows),
    )
    event = next(r for r in rows if r["event_type"] == "request" and r["model"] == model)
    assert event["ai_classification"] == "recognized"
    assert [r["fingerprint"] for r in event["credentials"]] == [
        Identity(directory).fingerprint(value) for value in secrets
    ]
    if secrets:
        checked = wait_validation(directory, event)
        assert len(checked["credentials"]) == len(secrets)
    assert len(validator.received) == before + len(secrets)
    public = (directory / "events.jsonl").read_text() + json.dumps(validator.received)
    assert "dummy-" not in public
    assert "ZHVtbXktYmFzaWM=" not in public


def test_rotating_and_reusing_key_preserves_flow_correlation(observed_api):
    client, (_, https, _), directory, _ = observed_api
    values = [
        "dummy-rotation-one",
        "dummy-rotation-one",
        "dummy-rotation-two",
        "dummy-rotation-one",
    ]
    for index, value in enumerate(values):
        assert (
            client.post(
                f"https://localhost:{https.server_port}/v1/responses",
                headers={"Authorization": "Bearer " + value},
                json={"model": f"rotation-model-{index}", "input": PROMPT},
            ).status_code
            == 200
        )
    rows = wait_events(
        directory,
        lambda rows: (
            sum(
                r["event_type"] == "request" and (r["model"] or "").startswith("rotation-model-")
                for r in rows
            )
            == 4
        ),
    )
    events = sorted(
        (
            r
            for r in rows
            if r["event_type"] == "request" and (r["model"] or "").startswith("rotation-model-")
        ),
        key=lambda r: r["model"],
    )
    assert len({r["flow_id"] for r in events}) == 4
    assert [r["credentials"][0]["fingerprint"] for r in events] == [
        Identity(directory).fingerprint(value) for value in values
    ]


def test_untrusted_upstream_tls_is_visible_and_next_request_works(observed_api, untrusted_upstream):
    client, (_, https, _), directory, _ = observed_api
    before = len(list(read_events(directory / "events.jsonl")))
    try:
        response = client.post(
            f"https://localhost:{untrusted_upstream.server_port}/v1/responses",
            headers={"Authorization": "Bearer " + SECRET},
            json={"model": "bad-upstream-model", "input": PROMPT},
        )
    except httpx.TransportError:
        pass
    else:
        assert response.status_code == 502
    wait_events(
        directory,
        lambda rows: any(r["capture_issue"] == "upstream_tls_failed" for r in rows[before:]),
    )
    assert (
        client.post(
            f"https://localhost:{https.server_port}/v1/responses",
            json={"model": "after-upstream-failure", "input": "synthetic"},
        ).status_code
        == 200
    )


def test_cancelled_upload_is_cleaned_up_and_next_request_works(observed_api, state):
    client, (_, https, _), directory, _ = observed_api
    settings = tomllib.loads((state / "lifecycle.toml").read_text())
    mode = os.environ.get("WATCHTOWER_CAPTURE_MODE", "explicit")
    before = len(list(read_events(directory / "events.jsonl")))

    async def cancel_upload():
        started = asyncio.Event()
        hold = asyncio.Event()

        async def chunks():
            yield b'{"model":"cancelled-upload-model","input":"PRIVATE-UPLOAD-PREFIX'
            started.set()
            await hold.wait()

        async with httpx.AsyncClient(
            proxy=f"http://127.0.0.1:{settings['listen_port']}" if mode == "explicit" else None,
            verify=ssl.create_default_context(
                cafile=str(directory / "mitmproxy/mitmproxy-ca-cert.pem")
            ),
            http2=True,
            timeout=5,
            trust_env=False,
        ) as sender:
            task = asyncio.create_task(
                sender.post(
                    f"https://localhost:{https.server_port}/v1/responses",
                    headers={
                        "Authorization": "Bearer " + SECRET,
                        "Content-Type": "application/json",
                    },
                    content=chunks(),
                )
            )
            try:
                await asyncio.wait_for(started.wait(), 5)
                await asyncio.to_thread(
                    wait_events,
                    directory,
                    lambda rows: any(r["event_type"] == "request_headers" for r in rows[before:]),
                )
            finally:
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task

    asyncio.run(cancel_upload())
    assert (
        client.post(
            f"https://localhost:{https.server_port}/v1/responses",
            json={"model": "after-upload-cancelled", "input": "synthetic"},
        ).status_code
        == 200
    )
    rows = wait_events(
        directory,
        lambda rows: any(r["capture_issue"] == "http_transport_error" for r in rows[before:]),
    )
    assert not any(
        r["event_type"] == "request" and r["model"] == "cancelled-upload-model" for r in rows
    )
    assert "PRIVATE-UPLOAD-PREFIX" not in (directory / "events.jsonl").read_text()


@pytest.mark.parametrize("scheme", ["http", "https"])
def test_local_server_started_after_capture_receives_requests(observed_api, scheme):
    client, (_, _, cert), directory, _ = observed_api
    server = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
    if scheme == "https":
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, cert.with_name("upstream-key.pem"))
        server.socket = tls.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    model = f"late-local-{scheme}-model"
    try:
        assert (
            client.post(
                f"{scheme}://127.0.0.1:{server.server_port}/api/generate",
                json={"model": model, "prompt": "synthetic"},
            ).status_code
            == 200
        )
        wait_events(
            directory,
            lambda rows: any(r["event_type"] == "request" and r["model"] == model for r in rows),
        )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)
