"""Protocol recognition is independent of application and provider."""

import json
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from watchtower.models import Endpoint

PROVIDERS = {
    "openai": ("api.openai.com",),
    "anthropic": ("api.anthropic.com",),
    "google": ("generativelanguage.googleapis.com",),
    "xai": ("api.x.ai",),
    "openrouter": ("openrouter.ai",),
    "groq": ("api.groq.com",),
    "mistral": ("api.mistral.ai",),
    "deepseek": ("api.deepseek.com",),
    "ollama_cloud": ("ollama.com",),
}


@dataclass
class Recognition:
    protocol: str | None = None
    operation: str | None = None
    model: str | None = None
    recognized: bool = False


def endpoint(host: str, port: int, scheme: str | None = None) -> Endpoint:
    import ipaddress

    normalized = host.lower().rstrip(".")
    scope = "unknown"
    if normalized == "localhost" or normalized.endswith(".localhost"):
        scope = "loopback"
    else:
        try:
            address = ipaddress.ip_address(normalized.strip("[]"))
        except ValueError:
            pass  # A hostname is not proof of either a public or private destination.
        else:
            scope = (
                "loopback"
                if address.is_loopback
                else ("private" if address.is_private else "external")
            )
    provider = next(
        (name for name, hosts in PROVIDERS.items() if normalized in hosts),
        None,
    )
    if normalized.endswith(".openai.azure.com"):
        provider = "azure"
    return Endpoint(host=host, port=port, scheme=scheme, scope=scope, provider=provider)


def recognize(path: str, body: bytes, method: str = "POST") -> Recognition:
    path = urlsplit(path).path
    try:
        payload = json.loads(body)
    except (ValueError, UnicodeError):
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    model = payload.get("model")
    model = model[:256] if isinstance(model, str) else None
    if method.upper() != "POST":
        return Recognition()

    rules = [
        (r"(?:^|/)chat/completions$", "openai", "chat_completions", "messages"),
        (r"(?:^|/)responses$", "openai", "responses", "input"),
        (r"(?:^|/)messages$", "anthropic", "messages", "messages"),
        (r"^/api/chat$", "ollama", "chat", "messages"),
        (r"^/api/generate$", "ollama", "generate", "prompt"),
        (r"(?:^|/)embeddings$", "openai", "embeddings", "input"),
        (r"^/api/embed$", "ollama", "embed", "input"),
    ]
    for pattern, protocol, operation, field_name in rules:
        if re.search(pattern, path):
            return Recognition(
                protocol,
                operation,
                model,
                isinstance(
                    payload.get(field_name), list if field_name == "messages" else (str, list)
                )
                and model is not None,
            )
    match = re.search(r"/models/([^/:]+):(streamGenerateContent|generateContent)$", path)
    if match:
        return Recognition(
            "gemini", match[2], match[1][:256], isinstance(payload.get("contents"), list)
        )
    return Recognition()
