import asyncio
import json

import pytest
from mitmproxy import connection, http

from watchtower.capture import Capture
from watchtower.credentials import Credential
from watchtower.engine import Engine
from watchtower.events import read_events
from watchtower.models import Endpoint, ProcessInfo, ValidationResult


class StandaloneCapture(Capture):
    def _process(self, client):
        return ProcessInfo()


def flow(path="/v1/chat/completions", headers=None):
    value = http.HTTPFlow(
        connection.Client(peername=("127.0.0.1", 50000), sockname=("127.0.0.1", 8080)),
        connection.Server(address=("custom.test", 443)),
    )
    value.request = http.Request.make("POST", "https://custom.test" + path, headers=headers or {})
    return value


async def test_bounded_capture_preserves_all_forwarded_bytes_and_reports_truncation(config):
    config.body_limit = 1024
    engine = Engine(config)
    capture = StandaloneCapture(engine)
    request = flow(headers={"Authorization": "Bearer test-secret"})
    capture.requestheaders(request)
    chunks = [b"a" * 800, b"b" * 800]
    assert [request.request.stream(chunk) for chunk in chunks] == chunks
    assert len(capture.states[request.id].prefix) == 1024
    capture.request(request)
    jobs = []
    while not engine.queue.empty():
        jobs.append(engine.queue.get_nowait())
        engine.queue.task_done()
    assert jobs[-1].event.visibility == "partial"
    assert jobs[-1].event.capture_issue == "request_body_limit"
    assert jobs[-1].event.ai_classification == "suspected"
    assert len(capture.states[request.id].prefix) == 0
    await engine.close()


async def test_response_streaming_and_error_cleanup(config):
    engine = Engine(config)
    capture = StandaloneCapture(engine)
    request = flow()
    capture.requestheaders(request)
    request.response = http.Response.make(200)
    capture.responseheaders(request)
    data = b"data: hello\n\n"
    assert request.response.stream(data) == data
    capture.response(request)
    assert request.id not in capture.states
    request2 = flow()
    capture.requestheaders(request2)
    capture.error(request2)
    assert not capture.states
    await engine.close()


async def test_unenrolled_endpoint_has_no_body_observer(config):
    engine = Engine(config)
    capture = StandaloneCapture(engine)
    request = flow(headers={"Authorization": "Bearer dummy-unenrolled-key"})
    request.request.host = "unenrolled.test"
    capture.requestheaders(request)
    assert request.request.stream is True
    assert request.id not in capture.states
    assert engine.queue.empty()
    await engine.close()


@pytest.mark.parametrize("body_kind", ["ordinary", "oversized", "encoded"])
async def test_all_scope_keeps_unconfirmed_requests_metadata_only(config, body_kind):
    config.inspection_scope = "all"
    config.inspection_endpoints = []
    config.body_limit = 1024
    engine = Engine(config)
    capture = StandaloneCapture(engine)
    value = flow(headers={"Authorization": "Bearer dummy-unconfirmed-key"})
    value.request.host = "new-gateway.example"
    field = "document" if body_kind == "ordinary" else "input"
    payload = json.dumps({"model": "private-model", field: "private-content"}).encode()
    if body_kind == "oversized":
        payload += b" " * 2048
    elif body_kind == "encoded":
        import gzip

        payload = gzip.compress(payload)
        value.request.headers["content-encoding"] = "gzip"
    await engine.start()
    capture.requestheaders(value)
    assert value.request.stream(payload) == payload
    capture.request(value)
    await engine.queue.join()
    await engine.close()
    public = config.event_file.read_text()
    request = next(row for row in read_events(config.event_file) if row["event_type"] == "request")
    assert request["endpoint"]["host"] == "new-gateway.example"
    assert request["visibility"] == "metadata"
    assert request["model"] is None
    assert request["protocol"] is None
    assert request["credentials"] == []
    assert (
        request["capture_issue"]
        == {
            "ordinary": None,
            "oversized": "request_body_limit",
            "encoded": "encoded_body_not_parsed",
        }[body_kind]
    )
    for marker in ("dummy-unconfirmed-key", "private-model", "private-content"):
        assert marker not in public


@pytest.mark.parametrize("scope", ["endpoints", "all"])
async def test_pipeline_redacts_key_reflected_as_model_and_does_not_store_prompts(config, scope):
    config.inspection_scope = scope
    engine = Engine(config)
    capture = StandaloneCapture(engine)
    await engine.start()
    value = flow(headers={"Authorization": "Bearer dummy-secret-123"})
    capture.requestheaders(value)
    payload = json.dumps(
        {"model": "dummy-secret-123", "messages": [{"role": "user", "content": "PRIVATE-PROMPT"}]}
    ).encode()
    assert value.request.stream(payload) == payload
    capture.request(value)
    await engine.queue.join()
    await engine.close()
    saved = config.event_file.read_text()
    assert "dummy-secret-123" not in saved
    assert "PRIVATE-PROMPT" not in saved
    records = [json.loads(line) for line in saved.splitlines()]
    event = next(row for row in records if row["event_type"] == "request")
    assert event["model"] == "[redacted]"
    assert event["ai_classification"] == "recognized"


async def test_overflow_is_counted_and_recorded(config):
    config.queue_size = 1
    engine = Engine(config)
    engine.submit(engine.event("diagnostic", detail="one"))
    engine.submit(engine.event("diagnostic", detail="two"))
    assert engine.dropped == 1
    await engine.close()
    assert "shutdown_dropped=1" in config.event_file.read_text()


async def test_saturated_validator_preserves_request_and_connection_events(config, monkeypatch):
    config.queue_size = 1
    config.workers = 1
    config.validator_socket = config.state_dir / "validator.sock"
    engine = Engine(config)
    started = asyncio.Event()
    release = asyncio.Event()

    async def slow_validation(request):
        started.set()
        await release.wait()
        return ValidationResult(validity="valid", authorization="allowed")

    async def idle_sensor():
        await asyncio.Future()

    monkeypatch.setattr(engine.validator, "validate", slow_validation)
    monkeypatch.setattr(engine.sensor, "refresh", idle_sensor)
    credential = Credential("bearer", "header:authorization", "dummy-queued-key")
    target = Endpoint(host="custom.test", port=443)

    async def submit_request(flow_id):
        engine.submit(
            engine.event("request", flow_id=flow_id, endpoint=target), [credential], validate=True
        )
        await asyncio.wait_for(engine.queue.join(), 1)

    await engine.start()
    try:
        await submit_request("inflight")
        await asyncio.wait_for(started.wait(), 1)
        await submit_request("queued")
        await submit_request("overflow")
        engine.submit(engine.event("connection", connection_id="unrelated"))
        await asyncio.wait_for(engine.queue.join(), 1)
        rows = list(read_events(config.event_file))
        requests = [row for row in rows if row["event_type"] == "request"]
        assert [row["flow_id"] for row in requests] == ["inflight", "queued", "overflow"]
        assert [row["credentials"][0]["validation"]["reason"] for row in requests] == [
            "validation_pending",
            "validation_pending",
            "validation_queue_full",
        ]
        assert any(row["connection_id"] == "unrelated" for row in rows)
        assert all(row["event_type"] != "validation" for row in rows)
    finally:
        release.set()
        await engine.close()

    rows = list(read_events(config.event_file))
    assert [row["flow_id"] for row in rows if row["event_type"] == "validation"] == [
        "inflight",
        "queued",
    ]
    assert "shutdown_dropped=0" in rows[-1]["detail"]
    assert "validation_dropped=1" in rows[-1]["detail"]


async def test_native_redirector_metadata_does_not_request_wireguard_only_keys(config, monkeypatch):
    import os
    from types import SimpleNamespace

    from mitmproxy import ctx

    engine = Engine(config)
    capture = Capture(engine)
    client = connection.Client(peername=("127.0.0.1", 50000), sockname=("127.0.0.1", 8080))

    class NativeWriter:
        def get_extra_info(self, name):
            if name == "pid":
                return os.getpid()
            raise KeyError(name)

    handler = SimpleNamespace(transports={client: SimpleNamespace(writer=NativeWriter())})
    proxy = SimpleNamespace(connections={client.id: handler})
    master = SimpleNamespace(addons=SimpleNamespace(get=lambda name: proxy))
    monkeypatch.setattr(ctx, "master", master, raising=False)
    await capture.client_connected(client)
    assert capture._process(client).pid == os.getpid()
    assert capture._process(client).started_at is not None
    assert capture._process(client).attribution == "native_redirector"
    await engine.close()
