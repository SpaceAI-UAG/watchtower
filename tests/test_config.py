import pytest
from pydantic import ValidationError

from watchtower.config import Config


def test_legacy_config_keeps_exact_endpoint_scope():
    config = Config(inspection_endpoints=["managed.example:443"])
    assert config.inspects("managed.example", 443)
    assert not config.inspects("new.example", 443)
    assert config.inspection_patterns() == [r"^managed\.example:443$"]
    assert not Config().inspects("new.example", 443)


def test_all_scope_includes_unknown_hosts_ports_and_loopback():
    config = Config(inspection_scope="all")
    for host, port in [("new.example", 9443), ("127.0.0.1", 11434), ("::1", 8000)]:
        assert config.inspects(host, port)
    assert config.inspection_patterns() == []
    assert config.inspection_endpoints == []


def test_invalid_inspection_scope_is_rejected():
    with pytest.raises(ValidationError):
        Config(inspection_scope="made-up")


@pytest.mark.parametrize(
    "endpoint",
    [
        "managed.example",
        "https://managed.example:443",
        "managed.example:0",
        "managed.example:65536",
        "managed.example:443/path",
    ],
)
def test_malformed_endpoint_configuration_is_rejected(endpoint):
    with pytest.raises(ValidationError):
        Config(inspection_endpoints=[endpoint])
