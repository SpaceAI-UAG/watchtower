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
