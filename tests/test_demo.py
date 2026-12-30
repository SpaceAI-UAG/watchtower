import asyncio
import http.client
import json
import sqlite3
import threading
from pathlib import Path

import pytest

from watchtower.credentials import Credential, Identity
from watchtower.database import Database, RawMessage
from watchtower.demo import DemoServer, read_demo
from watchtower.demo_validator import classify, enroll, serve
from watchtower.models import CredentialObservation, Endpoint, Event, ProcessInfo, ValidationResult
from watchtower.validation import ValidationRequest, Validator


def seed(config, model, secret, marker):
    config.database_enabled = True
    config.store_raw = True
    database = Database(config, Identity(config.state_dir))
    request = Event(
        event_type="request",
        capture_source="proxy",
        device_id="demo-device",
        flow_id=model,
        model=model,
        endpoint=Endpoint(host="localhost", port=1234, scope="loopback"),
        process=ProcessInfo(pid=123, name="demo-client"),
        protocol="openai",
    )
    response = Event(
        event_type="response", capture_source="proxy", device_id="demo-device", flow_id=model
    )
    database.write(
        request,
        RawMessage(
            "request",
            "POST",
            "http://localhost/v1/responses",
            [],
            marker.encode(),
            len(marker.encode()),
            False,
        ),
        [Credential("bearer", "header:authorization", secret)],
    )
    database.write(
        response,
        RawMessage(
            "response",
            "POST",
            "http://localhost/v1/responses",
            [],
            b"answer",
            6,
            False,
            status_code=200,
        ),
    )
    database.write(
        Event(
            event_type="validation",
            capture_source="proxy",
            device_id="demo-device",
            flow_id=model,
            credentials=[
                CredentialObservation(
                    kind="bearer",
                    location="header:authorization",
                    fingerprint=Identity(config.state_dir).fingerprint(secret),
                    validation=ValidationResult(
                        authorization="allowed", reason="demo_registered_key"
                    ),
                )
            ],
        )
    )
    database.close()


def test_demo_dataset_excludes_actual_keys_and_unrelated_records(config):
    seed(config, "stand-db-smoke-http-fake", "dummy-watchtower-stand-fake", "demo prompt")
    seed(config, "stand-db-smoke-http-real", "sk-real-key-marker", "private prompt")
    seed(config, "unrelated-model", "dummy-watchtower-stand-other", "unrelated prompt")
    rows = read_demo(config.database_file)
    assert len(rows) == 1
    assert rows[0]["secret"] == "dummy-watchtower-stand-fake"
    assert rows[0]["request_body"] == "demo prompt"
    assert rows[0]["response_body"] == "answer"
    assert rows[0]["pid"] == 123
    assert rows[0]["validation"]["authorization"] == "allowed"
    assert "private prompt" not in json.dumps(rows)
    assert "sk-real-key-marker" not in json.dumps(rows)


def test_demo_does_not_assume_approval_without_validator_result(config):
    seed(config, "stand-db-smoke-http-fake", "dummy-watchtower-stand-fake", "demo prompt")
    with sqlite3.connect(config.database_file) as database:
        database.execute("DELETE FROM events WHERE event_type='validation'")
    row = read_demo(config.database_file)[0]
    assert row["validation"]["authorization"] == "unknown"
    assert row["validation"]["reason"] == "not_configured"


def test_demo_http_enforces_local_host_and_same_origin(config):
    seed(config, "stand-db-smoke-http-fake", "dummy-watchtower-stand-fake", "demo prompt")
    server = DemoServer(0, config.state_dir, Path("unused-script"))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        for method, path, headers, expected in [
            ("GET", "/api/state", {}, 200),
            ("GET", "/api/state", {"Host": "foreign.example"}, 403),
            (
                "POST",
                "/api/run",
                {"Origin": "https://foreign.example", "Content-Type": "application/json"},
                403,
            ),
            ("POST", "/api/run", {"Content-Type": "application/x-www-form-urlencoded"}, 403),
        ]:
            connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=3)
            try:
                connection.request(method, path, headers=headers)
                response = connection.getresponse()
                assert response.status == expected
                body = response.read()
                if expected == 200:
                    assert json.loads(body)["records"][0]["pid"] == 123
            finally:
                connection.close()
        assert not server.job["running"]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def validation_request(identity, key):
    return ValidationRequest(
        request_id="demo-request",
        device_id=identity.device_id,
        endpoint_host="localhost",
        endpoint_port=1234,
        endpoint_scheme="https",
        protocol="openai",
        operation="chat_completions",
        process_uid=501,
        process_executable="/usr/bin/demo-client",
        credential_kind="bearer",
        credential_fingerprint=identity.fingerprint(key),
    )


async def test_demo_validator_checks_registered_fingerprints_over_private_socket(config):
    key = "dummy-watchtower-stand-registered-test"
    enroll(config.state_dir, key)
    identity = Identity(config.state_dir)
    registry = config.state_dir / "demo-approved.json"
    assert key not in registry.read_text()
    path = config.state_dir / "demo-validator.sock"
    ready = asyncio.Event()
    task = asyncio.create_task(serve(path, registry, ready))
    try:
        async with asyncio.timeout(3):
            await ready.wait()
        validator = Validator(path, timeout=1)
        own = await validator.validate(validation_request(identity, key))
        foreign = await validator.validate(
            validation_request(identity, "dummy-watchtower-stand-new")
        )
        mismatch = validation_request(identity, key).model_copy(
            update={"device_id": "other-device"}
        )
        different_device = await validator.validate(mismatch)
        assert own.authorization == "allowed"
        assert foreign.authorization == "denied"
        assert different_device.authorization == "unknown"
        assert own.validity == foreign.validity == "unverified"
        assert path.stat().st_mode & 0o777 == 0o600
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
    assert not path.exists()


@pytest.mark.parametrize("contents", [None, "invalid-json", '{"fingerprints":[]}'])
def test_demo_registry_failure_never_approves_key(config, contents):
    registry = config.state_dir / "demo-approved.json"
    if contents is not None:
        registry.write_text(contents)
    result = classify(validation_request(Identity(config.state_dir), "test-key"), registry)
    assert result.authorization == "unknown"
    assert result.validity == "error"
    with pytest.raises(ValueError, match="demo_keys_only"):
        enroll(config.state_dir, "non-demo-key")
