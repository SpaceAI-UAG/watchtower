"""Discover supported AI API formats on local destinations absent from the provider catalog."""

import json
import os
import ssl
import tomllib

import httpx
import pytest
from test_lifecycle import running_agent
from test_proxy import PROMPT, SECRET, SSE, fault_validator, wait_events, wait_validation
from test_proxy import state as state
from test_proxy import upstream as upstream

from watchtower.credentials import Identity
from watchtower.events import read_events

pytestmark = pytest.mark.integration


def test_all_destinations_recognizes_ai_and_keeps_other_requests_metadata_only(state, upstream):
    http, https, _ = upstream
    operations = [
        ("/custom/v1/chat/completions", {"model": "new-gateway-model", "messages": []}, "openai"),
        ("/api/v1/responses", {"model": "new-responses-model", "input": PROMPT}, "openai"),
        ("/v1/embeddings", {"model": "new-embedding-model", "input": PROMPT}, "openai"),
        ("/v1/messages", {"model": "new-anthropic-model", "messages": []}, "anthropic"),
        ("/v1beta/models/new-gemini-model:generateContent", {"contents": []}, "gemini"),
        ("/api/generate", {"model": "new-local-model", "prompt": PROMPT}, "ollama"),
    ]
    ordinary = [
        ("/ordinary/upload", {"model": "PRIVATE-ORDINARY-MODEL", "input": PROMPT}),
        ("/v1/messages", {"model": "PRIVATE-ORDINARY-MODEL", "document": PROMPT}),
        ("/v1beta/models/PRIVATE-ORDINARY-MODEL:generateContent", {"document": PROMPT}),
        ("/v1/responses", []),
        ("/v1/messages", None),
    ]
    with running_agent(
        state,
        upstream,
        inspection_scope="all",
        inspection_endpoints=[],
        validator_socket=str(state / "absent.sock"),
    ) as (_, client, directory):
        with fault_validator(directory) as validator:
            for index, (path, body, protocol) in enumerate(operations):
                credential = f"dummy-discovery-key-{index}"
                # Query credentials on Gemini, header credentials on other remote APIs,
                # and no credentials for the local model server.
                headers = (
                    {}
                    if protocol in {"gemini", "ollama"}
                    else {"Authorization": "Bearer " + credential}
                )
                params = {"key": credential} if protocol == "gemini" else {}
                base = (
                    f"https://localhost:{https.server_port}"
                    if protocol != "ollama"
                    else f"http://127.0.0.1:{http.server_port}"
                )
                assert (
                    client.post(base + path, headers=headers, params=params, json=body).status_code
                    == 200
                )
                rows = wait_events(
                    directory,
                    lambda rows, body=body: any(
                        r["event_type"] == "request"
                        and r["model"] == body.get("model", "new-gemini-model")
                        for r in rows
                    ),
                )
                event = next(
                    r
                    for r in rows
                    if r["event_type"] == "request"
                    and r["model"] == body.get("model", "new-gemini-model")
                )
                assert event["protocol"] == protocol
                assert event["ai_classification"] == "recognized"
                assert event["endpoint"]["provider"] is None
                if os.environ.get("WATCHTOWER_CAPTURE_MODE") == "local":
                    assert event["process"]["pid"] == os.getpid()
                if protocol == "ollama":
                    assert event["credentials"] == []
                    assert event["endpoint"]["scope"] == "loopback"
                else:
                    assert event["credentials"][0]["fingerprint"] == Identity(
                        directory
                    ).fingerprint(credential)
                    wait_validation(directory, event)
            before = len(
                [r for r in read_events(directory / "events.jsonl") if r["event_type"] == "request"]
            )
            for path, body in ordinary:
                assert (
                    client.post(
                        f"https://localhost:{https.server_port}" + path,
                        headers={"Authorization": "Bearer " + SECRET},
                        params={"key": SECRET},
                        json=body,
                    ).status_code
                    == 200
                )
            rows = wait_events(
                directory,
                lambda rows: (
                    sum(r["event_type"] == "request" for r in rows) >= before + len(ordinary)
                ),
            )
            others = [r for r in rows if r["event_type"] == "request"][before:]
            assert len(others) == len(ordinary)
            assert all(
                r["visibility"] == "metadata"
                and r["credentials"] == []
                and r["model"] is None
                and r["protocol"] is None
                for r in others
            )
            assert len(validator.received) == 5
            assert all(
                r["credential_fingerprint"] != Identity(directory).fingerprint(SECRET)
                for r in validator.received
            )
            with client.stream(
                "POST", f"http://127.0.0.1:{http.server_port}/stream", json={"document": PROMPT}
            ) as response:
                assert b"".join(response.iter_bytes()) == SSE
        public = (
            (directory / "events.jsonl").read_text()
            + (state / "lifecycle.log").read_text()
            + json.dumps(validator.received)
        )
        for marker in (SECRET, PROMPT, "PRIVATE-ORDINARY-MODEL", "dummy-discovery-key-"):
            assert marker not in public


def test_all_scope_respects_tls_passthrough_exemption(state, upstream):
    _, https, cert = upstream
    with running_agent(
        state,
        upstream,
        inspection_scope="all",
        inspection_endpoints=[],
        ignore_hosts=[rf"^localhost:{https.server_port}$"],
    ) as (_, _, directory):
        settings = tomllib.loads((state / "lifecycle.toml").read_text())
        before = len(list(read_events(directory / "events.jsonl")))
        mode = os.environ.get("WATCHTOWER_CAPTURE_MODE", "explicit")
        with httpx.Client(
            proxy=f"http://127.0.0.1:{settings['listen_port']}" if mode == "explicit" else None,
            verify=ssl.create_default_context(cafile=str(cert)),
            trust_env=False,
            timeout=5,
        ) as client:
            assert (
                client.post(
                    f"https://localhost:{https.server_port}/v1/responses",
                    headers={"Authorization": "Bearer " + SECRET},
                    json={"model": "exempt-model", "input": PROMPT},
                ).status_code
                == 200
            )
    rows = list(read_events(directory / "events.jsonl"))[before:]
    assert not any(
        r["event_type"] in {"request_headers", "request", "response", "validation"}
        and (r["endpoint"] or {}).get("port") == https.server_port
        for r in rows
    )


def test_all_scope_parallel_ai_and_ordinary_requests_keep_credential_boundaries(state, upstream):
    import asyncio
    import time
    from statistics import quantiles

    from test_proxy import PreferHTTP2

    _, https, _ = upstream
    count = int(os.environ.get("WATCHTOWER_STRESS_REQUESTS", "200"))
    assert 20 <= count <= 2000
    expected_ai = {index for index in range(count) if index % 2 == 0}
    with running_agent(
        state,
        upstream,
        inspection_scope="all",
        inspection_endpoints=[],
        validator_socket=str(state / "absent.sock"),
    ) as (_, _, directory):
        with fault_validator(directory) as validator:
            settings = tomllib.loads((state / "lifecycle.toml").read_text())
            mode = os.environ.get("WATCHTOWER_CAPTURE_MODE", "explicit")
            before = len(list(read_events(directory / "events.jsonl")))
            identity = Identity(directory)

            async def workload():
                context = PreferHTTP2(ssl.PROTOCOL_TLS_CLIENT)
                context.load_verify_locations(
                    cafile=str(directory / "mitmproxy/mitmproxy-ca-cert.pem")
                )
                gate = asyncio.Semaphore(16)
                async with httpx.AsyncClient(
                    proxy=f"http://127.0.0.1:{settings['listen_port']}"
                    if mode == "explicit"
                    else None,
                    verify=context,
                    http2=True,
                    timeout=15,
                    trust_env=False,
                    limits=httpx.Limits(max_connections=1),
                ) as client:

                    async def send(index):
                        kind = index % 6
                        key = f"dummy-mixed-ai-key-{index}"
                        model = f"mixed-ai-model-{index}"
                        params = {}
                        headers = {"Authorization": "Bearer " + key}
                        if kind == 0:
                            path = "/v1/responses"
                            payload = {"model": model, "input": PROMPT}
                        elif kind == 2:
                            path = "/v1/messages"
                            headers = {"x-api-key": key}
                            payload = {"model": model, "messages": []}
                        elif kind == 4:
                            path = f"/v1beta/models/{model}:generateContent"
                            headers = {}
                            params = {"key": key}
                            payload = {"contents": []}
                        else:
                            path = "/ordinary/upload" if kind == 1 else "/v1/messages"
                            headers = {"Authorization": f"Bearer dummy-mixed-ordinary-key-{index}"}
                            payload = {
                                "model": f"PRIVATE-MIXED-ORDINARY-{index}",
                                "document": PROMPT,
                            }
                        async with gate:
                            started = time.monotonic()
                            response = await client.post(
                                f"https://localhost:{https.server_port}" + path,
                                headers=headers,
                                params=params,
                                json=payload,
                            )
                            assert response.status_code == 200
                            assert response.http_version == "HTTP/2"
                            return time.monotonic() - started

                    return await asyncio.gather(*(send(index) for index in range(count)))

            started = time.monotonic()
            durations = asyncio.run(workload())
            elapsed = time.monotonic() - started
            rows = wait_events(
                directory,
                lambda rows: sum(row["event_type"] == "response" for row in rows[before:]) >= count,
            )[before:]
            requests = [row for row in rows if row["event_type"] == "request"]
            assert len(requests) == count
            assert len({row["flow_id"] for row in requests}) == count
            recognized = [row for row in requests if row["ai_classification"] == "recognized"]
            assert {
                int(row["model"].removeprefix("mixed-ai-model-")) for row in recognized
            } == expected_ai
            fingerprints = {
                identity.fingerprint(f"dummy-mixed-ai-key-{index}") for index in expected_ai
            }
            for row in recognized:
                index = int(row["model"].removeprefix("mixed-ai-model-"))
                assert row["credentials"][0]["fingerprint"] == identity.fingerprint(
                    f"dummy-mixed-ai-key-{index}"
                )
                if mode == "local":
                    assert row["process"]["pid"] == os.getpid()
            ordinary = [row for row in requests if row["ai_classification"] != "recognized"]
            assert len(ordinary) == count - len(expected_ai)
            assert all(
                row["visibility"] == "metadata"
                and row["credentials"] == []
                and row["model"] is None
                and row["protocol"] is None
                for row in ordinary
            )
            ordinary_ids = {row["flow_id"] for row in ordinary}
            assert all(
                row["visibility"] == "metadata"
                and row["credentials"] == []
                and row["protocol"] is None
                for row in rows
                if row["event_type"] == "response" and row["flow_id"] in ordinary_ids
            )
            assert validator.received
            assert all(row["credential_fingerprint"] in fingerprints for row in validator.received)
        public = (directory / "events.jsonl").read_text() + (state / "lifecycle.log").read_text()
        for marker in (PROMPT, "dummy-mixed-", "PRIVATE-MIXED-ORDINARY-"):
            assert marker not in public
        print(
            f"mixed scope=all requests={count} ai={len(expected_ai)} ordinary={len(ordinary)} "
            f"concurrency=16 elapsed={elapsed:.3f}s p95={quantiles(durations, n=100)[94]:.3f}s"
        )
