from __future__ import annotations

import base64
import json
from datetime import datetime, timezone

import pytest
import respx
from httpx import Response

from operon_sdk import OperonConfig
from operon_sdk.auth import token_provider as token_provider_module
from operon_sdk.auth.token_provider import (
    AccessToken,
    ClientCredentialsTokenProvider,
    decode_token_claims,
)
from operon_sdk.errors import ValidationError


def build_token(claims: dict[str, object]) -> str:
    header = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
    payload = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    return f"{header}.{payload}.sig"


@pytest.mark.asyncio
async def test_token_cached_until_expiry() -> None:
    config = OperonConfig(
        client_id="client",
        client_secret="secret",
        token_url="https://example.com/token",
    )

    provider = ClientCredentialsTokenProvider(config)
    with respx.mock(base_url="https://example.com") as mock:
        route = mock.post("/token")
        route.return_value = Response(
            200,
            json={
                "access_token": build_token(
                    {
                        "participant_did": "did:test:123",
                        "workstream_id": "wstr-1",
                        "customer_id": "cust-1",
                        "workspace_id": "wksp-1",
                    }
                ),
                "expires_in": 300,
            },
        )

        token1 = await provider.get_token()
        token2 = await provider.get_token()

    assert route.call_count == 1
    assert token1.value == token2.value
    assert token1.participant_did == "did:test:123"
    assert token1.workstream_id == "wstr-1"
    assert token1.customer_id == "cust-1"
    assert token1.workspace_id == "wksp-1"


@pytest.mark.asyncio
async def test_force_refresh_replaces_cached_token() -> None:
    config = OperonConfig(
        client_id="client",
        client_secret="secret",
        token_url="https://example.com/token",
    )

    provider = ClientCredentialsTokenProvider(config)
    with respx.mock(base_url="https://example.com") as mock:
        route = mock.post("/token")
        route.side_effect = [
            Response(
                200,
                json={
                    "access_token": build_token({"participant_did": "did:one"}),
                    "expires_in": 300,
                },
            ),
            Response(
                200,
                json={
                    "access_token": build_token({"participant_did": "did:two"}),
                    "expires_in": 300,
                },
            ),
        ]

        token1 = await provider.get_token()
        token2 = await provider.force_refresh()

    assert route.call_count == 2
    assert token1.value != token2.value
    assert token2.participant_did == "did:two"


def test_decode_token_claims_falls_back_to_channel_id() -> None:
    token = build_token({"channel_id": "legacy-channel"})
    claims = decode_token_claims(token)
    assert claims.workstream_id == "legacy-channel"


def test_decode_token_claims_prefers_workstream_and_includes_participant_name() -> None:
    token = build_token(
        {
            "participant_name": "Provider One",
            "workstream_id": "current-workstream",
            "channel_id": "legacy-workstream",
        }
    )

    claims = decode_token_claims(token)

    assert claims.participant_name == "Provider One"
    assert claims.workstream_id == "current-workstream"


def test_decode_token_claims_invalid_token() -> None:
    claims = decode_token_claims("invalid")
    assert claims.participant_did == ""
    assert claims.workstream_id == ""


def test_normalize_access_token_uses_explicit_scalars_and_empty_collections() -> None:
    normalize_access_token = getattr(token_provider_module, "normalize_access_token", None)
    assert normalize_access_token is not None
    exp = 1_800_000_000
    encoded = build_token(
        {
            "participant_did": "did:test:jwt",
            "participant_id": "participant-jwt",
            "participant_name": "JWT Name",
            "workstream_id": "workstream-jwt",
            "workspace_id": "workspace-jwt",
            "customer_id": "customer-jwt",
            "email": "jwt@example.com",
            "name": "JWT User",
            "tenant_ids": [" tenant-jwt ", ""],
            "roles": [" role-jwt ", ""],
            "member_id": "member-jwt",
            "session_id": "session-jwt",
            "org_id": "org-jwt",
            "exp": exp,
        }
    )

    normalized = normalize_access_token(
        AccessToken(
            value=f"  {encoded}  ",
            participant_did=" did:test:explicit ",
            participant_name=" Explicit Name ",
            roles=[],
            tenant_ids=[],
        )
    )

    assert normalized.value == encoded
    assert normalized.participant_did == "did:test:explicit"
    assert normalized.participant_id == "participant-jwt"
    assert normalized.participant_name == "Explicit Name"
    assert normalized.workstream_id == "workstream-jwt"
    assert normalized.workspace_id == "workspace-jwt"
    assert normalized.customer_id == "customer-jwt"
    assert normalized.email == "jwt@example.com"
    assert normalized.name == "JWT User"
    assert normalized.tenant_ids == []
    assert normalized.roles == []
    assert normalized.member_id == "member-jwt"
    assert normalized.session_id == "session-jwt"
    assert normalized.org_id == "org-jwt"
    assert normalized.expires_at == datetime.fromtimestamp(exp, tz=timezone.utc)


def test_normalize_access_token_falls_back_for_absent_lists_and_blank_scalars() -> None:
    normalize_access_token = getattr(token_provider_module, "normalize_access_token", None)
    assert normalize_access_token is not None
    encoded = build_token(
        {
            "participant_did": "did:test:jwt",
            "tenant_ids": [" tenant-a ", "", "tenant-b"],
            "roles": [" reviewer ", "admin"],
        }
    )

    normalized = normalize_access_token(
        AccessToken(
            value=encoded,
            participant_did="   ",
            tenant_ids=None,
            roles=None,
        )
    )

    assert normalized.participant_did == "did:test:jwt"
    assert normalized.tenant_ids == ["tenant-a", "tenant-b"]
    assert normalized.roles == ["reviewer", "admin"]


def test_normalize_access_token_prefers_explicit_expiration() -> None:
    normalize_access_token = getattr(token_provider_module, "normalize_access_token", None)
    assert normalize_access_token is not None
    encoded = build_token({"exp": 1_800_000_000})
    explicit = datetime(2030, 1, 2, 3, 4, tzinfo=timezone.utc)

    normalized = normalize_access_token(AccessToken(value=encoded, expires_at=explicit))

    assert normalized.expires_at is explicit


def test_normalize_access_token_accepts_opaque_bearer() -> None:
    normalize_access_token = getattr(token_provider_module, "normalize_access_token", None)
    assert normalize_access_token is not None

    normalized = normalize_access_token(AccessToken(value="  opaque-token  "))

    assert normalized.value == "opaque-token"
    assert normalized.participant_did == ""
    assert normalized.expires_at is None


def test_normalize_access_token_rejects_blank_bearer() -> None:
    normalize_access_token = getattr(token_provider_module, "normalize_access_token", None)
    assert normalize_access_token is not None

    with pytest.raises(ValidationError, match="token provider returned empty access token"):
        normalize_access_token(AccessToken(value="   "))
