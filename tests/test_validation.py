import asyncio
import json

import pytest

from watchtower.validation import ValidationRequest, Validator, check_socket


def request(**changes):
    values = dict(
        request_id="request-1",
        device_id="device-1",
        endpoint_host="unknown.example",
        endpoint_port=443,
        endpoint_scheme="https",
        protocol="openai",
        operation="responses",
        process_uid=501,
        process_executable="/bin/client",
        credential_kind="bearer",
        credential_fingerprint="hmac-sha256:" + "a" * 64,
    )
    values.update(changes)
    return ValidationRequest(**values)


async def server(path, callback):
    async def handle(reader, writer):
        try:
            payload = json.loads(await reader.readline())
            response = await callback(payload)
            writer.write(json.dumps(response).encode() + b"\n")
            await writer.drain()
        finally:
            writer.close()

    instance = await asyncio.start_unix_server(handle, path)
    path.chmod(0o600)
    return instance


async def test_real_private_ipc_and_cache_separates_policy_context(state):
    seen = []

    async def reply(payload):
        seen.append(payload)
        return {
            "request_id": payload["request_id"],
            "validity": "valid",
            "authorization": "denied",
            "reason": "not_registered",
            "ttl_seconds": 10,
        }

    path = state / "v.sock"
    async with await server(path, reply):
        client = Validator(path, 1)
        result = await client.validate(request())
        assert result.validity == "valid"
        assert result.authorization == "denied"
        await client.validate(request(request_id="request-2"))
        assert len(seen) == 1
        await client.validate(request(endpoint_host="other.example"))
        await client.validate(request(process_uid=502))
        assert len(seen) == 3
        assert seen[0]["schema_version"] == 2
        assert seen[0]["credential_fingerprint"] == request().credential_fingerprint
        assert "credential" not in seen[0]


@pytest.mark.parametrize(
    "bad_reply",
    [
        {"request_id": "wrong", "validity": "valid"},
        {"request_id": "request-1", "validity": "made_up"},
        {"request_id": "request-1", "ttl_seconds": 999999},
        {"request_id": "request-1", "secret_echo": "never-log"},
        [],
    ],
)
async def test_invalid_validator_response_fails_to_unknown(state, bad_reply):
    async def reply(payload):
        return bad_reply

    path = state / "v.sock"
    async with await server(path, reply):
        result = await Validator(path, 0.1).validate(request())
    assert result.validity == "error"
    assert result.authorization == "unknown"


async def test_timeout_and_absent_validator_do_not_approve_key(state):
    finished = asyncio.Event()

    async def reply(payload):
        await finished.wait()
        return {}

    path = state / "v.sock"
    async with await server(path, reply):
        result = await Validator(path, 0.02).validate(request())
        assert result.reason == "validator_timeout"
        finished.set()
        await asyncio.sleep(0)
    assert (await Validator(None, 1).validate(request())).validity == "unverified"


async def test_socket_permissions_are_checked_before_sending_credentials(state):
    async def reply(payload):
        pytest.fail("unsafe socket must not receive secret")

    path = state / "v.sock"
    async with await server(path, reply):
        path.chmod(0o666)
        with pytest.raises(ValueError):
            check_socket(path)
        result = await Validator(path, 1).validate(request())
        assert result.validity == "error"


@pytest.mark.parametrize("value", [True, False, None, "invalid", 123])
async def test_non_object_validator_reply_is_rejected(state, value):
    async def reply(payload):
        return value

    path = state / "v.sock"
    async with await server(path, reply):
        result = await Validator(path, 0.1).validate(request())
    assert result.validity == "error"


@pytest.mark.parametrize(
    "context",
    [
        {"endpoint_host": "another.example"},
        {"endpoint_port": 9443},
        {"endpoint_scheme": "http"},
        {"protocol": "anthropic"},
        {"operation": "embeddings"},
        {"process_uid": 502},
        {"process_executable": "/bin/new-client"},
        {"device_id": "new-installation"},
        {"credential_kind": "api_key"},
        {"credential_fingerprint": "hmac-sha256:" + "b" * 64},
    ],
    ids=[
        "host",
        "port",
        "scheme",
        "protocol",
        "operation",
        "uid",
        "executable",
        "device",
        "kind",
        "fingerprint",
    ],
)
async def test_cached_permission_does_not_cross_policy_context(state, context):
    seen = []

    async def reply(payload):
        seen.append(payload)
        return {
            "request_id": payload["request_id"],
            "validity": "valid",
            "authorization": "allowed" if len(seen) == 1 else "denied",
            "ttl_seconds": 60,
        }

    async with await server(state / "v.sock", reply):
        client = Validator(state / "v.sock", 1)
        assert (await client.validate(request())).authorization == "allowed"
        assert (await client.validate(request(**context))).authorization == "denied"
        assert (
            await client.validate(request(request_id="base-context-again"))
        ).authorization == "allowed"
        assert len(seen) == 2


async def test_cached_permission_refreshes_after_expiry(state, monkeypatch):
    from types import SimpleNamespace

    instant = [100.0]
    monkeypatch.setattr("watchtower.validation.time", SimpleNamespace(monotonic=lambda: instant[0]))
    seen = []

    async def reply(payload):
        seen.append(payload)
        return {
            "request_id": payload["request_id"],
            "validity": "valid",
            "authorization": "allowed" if len(seen) == 1 else "denied",
            "ttl_seconds": 10,
        }

    async with await server(state / "v.sock", reply):
        client = Validator(state / "v.sock", 1)
        assert (await client.validate(request())).authorization == "allowed"
        instant[0] = 109.0
        assert (await client.validate(request())).authorization == "allowed"
        assert len(seen) == 1
        instant[0] = 111.0
        assert (await client.validate(request())).authorization == "denied"
        assert len(seen) == 2


async def test_zero_ttl_permission_is_checked_on_every_request(state):
    seen = []

    async def reply(payload):
        seen.append(payload)
        return {
            "request_id": payload["request_id"],
            "validity": "valid",
            "authorization": "allowed" if len(seen) == 1 else "denied",
            "ttl_seconds": 0,
        }

    async with await server(state / "v.sock", reply):
        client = Validator(state / "v.sock", 1)
        assert (await client.validate(request())).authorization == "allowed"
        assert (await client.validate(request())).authorization == "denied"
        assert len(seen) == 2


async def test_cache_evicts_old_permission_and_retains_recent_permission(state):
    seen = []

    async def reply(payload):
        seen.append(payload)
        return {
            "request_id": payload["request_id"],
            "validity": "valid",
            "authorization": "allowed",
            "ttl_seconds": 3600,
        }

    async with await server(state / "v.sock", reply):
        client = Validator(state / "v.sock", 1)
        for index in range(1025):
            value = request(credential_fingerprint=f"hmac-sha256:{index:064x}")
            assert (await client.validate(value)).authorization == "allowed"
        assert len(client.cache) == 1024
        await client.validate(request(credential_fingerprint=f"hmac-sha256:{1024:064x}"))
        assert len(seen) == 1025
        await client.validate(request(credential_fingerprint=f"hmac-sha256:{0:064x}"))
        assert len(seen) == 1026
        assert len(client.cache) == 1024


@pytest.mark.parametrize("bad_reply", [b"\xff\n", b"x" * 5000 + b"\n", b'{"request_id":', b""])
async def test_bad_validator_wire_reply_does_not_break_next_exchange(state, bad_reply):
    seen = []

    async def handle(reader, writer):
        try:
            payload = json.loads(await reader.readline())
            seen.append(payload)
            if len(seen) == 1:
                writer.write(bad_reply)
            else:
                writer.write(
                    json.dumps(
                        {
                            "request_id": payload["request_id"],
                            "validity": "valid",
                            "authorization": "allowed",
                        }
                    ).encode()
                    + b"\n"
                )
            await writer.drain()
        finally:
            writer.close()

    path = state / "wire.sock"
    instance = await asyncio.start_unix_server(handle, path)
    path.chmod(0o600)
    async with instance:
        client = Validator(path, 1)
        failed = await client.validate(request())
        assert failed.validity == "error"
        assert failed.authorization == "unknown"
        recovered = await client.validate(request(request_id="next-exchange"))
        assert recovered.validity == "valid"
        assert recovered.authorization == "allowed"
