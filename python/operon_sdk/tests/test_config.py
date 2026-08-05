from __future__ import annotations

from typing import Any

import pytest

from operon_sdk import OperonConfig
from operon_sdk.auth import AccessToken
from operon_sdk.config import (
    DEFAULT_BASE_URL,
    DEFAULT_HEARTBEAT_TIMEOUT,
    DEFAULT_TOKEN_LEEWAY,
    DEFAULT_TOKEN_URL,
)


class StaticProvider:
    def __init__(self, token: AccessToken) -> None:
        self.token = token

    async def get_token(self) -> AccessToken:
        return self.token


def test_defaults() -> None:
    config = OperonConfig(client_id="client", client_secret="secret")
    assert config.base_url == DEFAULT_BASE_URL
    assert config.token_url == DEFAULT_TOKEN_URL
    assert config.token_leeway == DEFAULT_TOKEN_LEEWAY
    assert config.signing_algorithm == "EdDSA"
    assert config.session_heartbeat_interval == 0.0
    assert config.session_heartbeat_timeout == 0.0
    assert config.session_heartbeat_url == ""


def test_requires_credentials() -> None:
    with pytest.raises(ValueError):
        OperonConfig(client_id="", client_secret="secret")
    with pytest.raises(ValueError):
        OperonConfig(client_id="client", client_secret=" ")


def test_accepts_provider_only_configuration() -> None:
    provider = StaticProvider(AccessToken(value="opaque"))

    config = OperonConfig(token_provider=provider)

    assert config.token_provider is provider
    assert config.client_id == ""
    assert config.client_secret == ""
    assert config.token_url == ""


def test_accepts_complete_client_credentials_configuration() -> None:
    config = OperonConfig(client_id=" client ", client_secret=" secret ")

    assert config.client_id == "client"
    assert config.client_secret == "secret"
    assert config.token_url == DEFAULT_TOKEN_URL


def test_rejects_configuration_without_authentication() -> None:
    with pytest.raises(ValueError, match="client_id is required"):
        OperonConfig()


@pytest.mark.parametrize(
    ("field_name", "value"),
    [
        ("client_id", "client"),
        ("client_secret", "secret"),
        ("token_url", "https://example.com/token"),
        ("scope", "transactions:write"),
        ("audience", ["client-api"]),
    ],
)
def test_rejects_provider_mixed_with_client_credential_settings(
    field_name: str, value: Any
) -> None:
    provider = StaticProvider(AccessToken(value="opaque"))

    with pytest.raises(
        ValueError,
        match="token_provider cannot be used with client credential settings",
    ):
        OperonConfig(token_provider=provider, **{field_name: value})


def test_rejects_provider_with_blank_audience_entry() -> None:
    provider = StaticProvider(AccessToken(value="opaque"))

    with pytest.raises(
        ValueError,
        match="token_provider cannot be used with client credential settings",
    ):
        OperonConfig(token_provider=provider, audience=[" "])


def test_rejects_unsupported_signing_algorithm() -> None:
    with pytest.raises(ValueError):
        OperonConfig(client_id="client", client_secret="secret", signing_algorithm="rsa")


def test_heartbeat_defaults_to_base_url_when_enabled() -> None:
    config = OperonConfig(
        client_id="client",
        client_secret="secret",
        base_url="https://example.com/api/",
        session_heartbeat_interval=60.0,
    )
    assert config.base_url == "https://example.com/api"
    assert config.session_heartbeat_timeout == DEFAULT_HEARTBEAT_TIMEOUT
    assert config.session_heartbeat_url == "https://example.com/api/v1/session/heartbeat"


def test_token_leeway_defaults_when_non_positive() -> None:
    config = OperonConfig(client_id="client", client_secret="secret", token_leeway=0)
    assert config.token_leeway == DEFAULT_TOKEN_LEEWAY
