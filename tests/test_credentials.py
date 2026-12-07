import json
import os

import pytest

from watchtower.config import private_file
from watchtower.credentials import Identity, extract, redact


def test_extracts_case_insensitive_auth_and_provider_headers():
    credentials = extract(
        [
            ("AUTHORIZATION", "Bearer token-123"),
            ("X-API-Key", "api-123"),
            ("x-goog-api-key", "google-123"),
        ],
        "key=ignored-on-unrelated-service",
    )
    assert [c.secret for c in credentials] == ["token-123", "api-123", "google-123"]
    assert "token-123" not in repr(credentials)


def test_google_query_and_credential_deduplication():
    result = extract(
        [("Authorization", "Bearer token-123"), ("Authorization", "Bearer token-123")],
        "key=google%2Btest&prompt=sk-not-a-credential",
        google_api=True,
    )
    assert [c.secret for c in result] == ["token-123", "google+test"]


def test_empty_malformed_and_prompt_headers_are_not_keys():
    assert (
        extract(
            [
                ("Authorization", "Bearer"),
                ("Authorization", "Bearer  "),
                ("x-api-key", ""),
                ("x-prompt", "sk-fake"),
            ],
            "prompt=sk-fake",
        )
        == []
    )


def test_basic_and_cookie_credentials_are_outside_key_matching():
    assert extract([("Authorization", "Basic dGVzdDp0ZXN0"), ("Cookie", "session=dummy")], "") == []


def test_identity_and_fingerprint_are_stable_private_and_device_scoped(state, tmp_path):
    first = Identity(state)
    second = Identity(state)
    other = Identity(tmp_path / "other")
    assert first.fingerprint("test-secret") == second.fingerprint("test-secret")
    assert first.fingerprint("test-secret") != other.fingerprint("test-secret")
    assert first.device_id == second.device_id
    assert state.stat().st_mode & 0o777 == 0o700
    assert (state / "identity.json").stat().st_mode & 0o777 == 0o600


def test_redacts_reflected_keys_in_nested_event_fields():
    value = {
        "model": "key-secret",
        "endpoint": {"host": "key-secret.example"},
        "validation": [{"reason": "error: key-secret"}],
    }
    assert "key-secret" not in json.dumps(redact(value, ["key-secret"]))


def test_identity_and_event_sink_reject_symlinks(state, tmp_path):
    target = tmp_path / "private"
    target.write_text("unchanged")
    (state / "identity.json").symlink_to(target)
    with pytest.raises(ValueError):
        Identity(state)
    with pytest.raises(OSError):
        private_file(state / "identity.json", append=True)
    assert target.read_text() == "unchanged"


def test_rejects_non_regular_event_file_without_blocking(state):
    path = state / "fifo"
    os.mkfifo(path)
    with pytest.raises((OSError, ValueError)):
        private_file(path, append=True)
