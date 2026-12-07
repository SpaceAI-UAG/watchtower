import json

import pytest

from watchtower.protocols import endpoint, recognize


@pytest.mark.parametrize(
    "path,payload,protocol",
    [
        ("/v1/chat/completions", {"model": "grok", "messages": []}, "openai"),
        ("/api/v1/chat/completions", {"model": "xai/grok", "messages": []}, "openai"),
        ("/custom/prefix/responses", {"model": "a", "input": "hello"}, "openai"),
        ("/v1/messages", {"model": "claude", "messages": []}, "anthropic"),
        ("/api/chat", {"model": "llama", "messages": []}, "ollama"),
        ("/api/generate", {"model": "llama", "prompt": "hello"}, "ollama"),
        ("/api/embed", {"model": "embed", "input": "hello"}, "ollama"),
        ("/v1/embeddings", {"model": "embed", "input": "hello"}, "openai"),
        ("/v1beta/models/gemini:generateContent", {"contents": []}, "gemini"),
        ("/v1/models/gemini:streamGenerateContent?key=redacted", {"contents": []}, "gemini"),
    ],
)
def test_recognizes_api_without_provider_or_application_allowlist(path, payload, protocol):
    result = recognize(path, json.dumps(payload).encode())
    assert result.recognized
    assert result.protocol == protocol


@pytest.mark.parametrize("body", [b"", b"garbage", b"[]", b"null", b'{"error":"unrelated"}'])
def test_endpoint_name_alone_does_not_confirm_ai(body):
    result = recognize("/v1/messages", body)
    assert result.protocol == "anthropic"
    assert not result.recognized


def test_non_post_and_unrelated_paths_are_unknown():
    assert not recognize("/v1/chat/completions", b'{"model":"x","messages":[]}', "GET").protocol
    assert not recognize("/ordinary/upload", b'{"model":"x","messages":[]}').protocol


def test_provider_is_distinct_from_protocol_and_requested_model():
    target = endpoint("openrouter.ai", 443, "https")
    result = recognize("/api/v1/chat/completions", b'{"model":"xai/grok","messages":[]}')
    assert target.provider == "openrouter"
    assert result.protocol == "openai"
    assert result.model == "xai/grok"
    assert endpoint("openrouter.ai.attacker.test", 443).provider is None


def test_local_ip_and_hostname_scope_is_not_assumed_from_dns():
    assert endpoint("127.0.0.1", 11434).scope == "loopback"
    assert endpoint("::1", 11434).scope == "loopback"
    assert endpoint("192.168.1.5", 8000).scope == "private"
    assert endpoint("custom-model.example", 443).scope == "unknown"
