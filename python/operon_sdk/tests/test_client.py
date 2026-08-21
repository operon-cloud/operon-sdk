from __future__ import annotations

import asyncio
import base64
import json
from datetime import datetime, timezone
from hashlib import sha256

import pytest
import respx
from httpx import Request, Response

import operon_sdk
from operon_sdk import (
    HEADER_OPERON_DID,
    HEADER_OPERON_PAYLOAD_HASH,
    HEADER_OPERON_SIGNATURE,
    HEADER_OPERON_SIGNATURE_ALGO,
    HEADER_OPERON_SIGNATURE_KEY,
    OperonClient,
    OperonConfig,
)
from operon_sdk.auth import AccessToken
from operon_sdk.errors import ApiError, ValidationError
from operon_sdk.models import (
    InteractionSummary,
    Signature,
    TransactionRequest,
    Workstream,
    WorkstreamState,
)


def build_token(claims: dict[str, object]) -> str:
    header = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
    payload = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    return f"{header}.{payload}.sig"


class StaticProvider:
    def __init__(self, token: AccessToken) -> None:
        self.token = token
        self.calls = 0

    async def get_token(self) -> AccessToken:
        self.calls += 1
        return self.token


class RotatingProvider:
    def __init__(self, tokens: list[AccessToken]) -> None:
        self.tokens = tokens
        self.calls = 0

    async def get_token(self) -> AccessToken:
        token = self.tokens[min(self.calls, len(self.tokens) - 1)]
        self.calls += 1
        return token


class RefreshingProvider(StaticProvider):
    def __init__(self, token: AccessToken) -> None:
        super().__init__(token)
        self.refresh_calls = 0

    async def force_refresh(self) -> AccessToken:
        self.refresh_calls += 1
        return self.token


class FailingProvider:
    def __init__(self, error: Exception) -> None:
        self.error = error

    async def get_token(self) -> AccessToken:
        raise self.error


@pytest.mark.asyncio
async def test_submit_transaction_self_sign_with_actor_assignee_fields() -> None:
    config = OperonConfig(
        client_id="client",
        client_secret="secret",
        base_url="https://example.com/api",
        token_url="https://example.com/oauth/token",
    )
    client = OperonClient(config)

    with respx.mock(base_url="https://example.com") as mock:
        token_value = build_token(
            {"participant_did": "did:test:source", "workstream_id": "wstr-123"}
        )
        mock.post("/oauth/token").return_value = Response(
            200,
            json={"access_token": token_value, "expires_in": 300},
        )

        mock.get("/api/v1/interactions").return_value = Response(
            200,
            json={
                "data": [
                    {
                        "id": "int-123",
                        "workstreamId": "wstr-123",
                        "sourceParticipantId": "p-src",
                        "targetParticipantId": "p-dst",
                    }
                ]
            },
        )
        mock.get("/api/v1/participants").return_value = Response(
            200,
            json={
                "data": [
                    {"id": "p-src", "did": "did:test:source"},
                    {"id": "p-dst", "did": "did:test:target"},
                ]
            },
        )

        mock.post("/api/v1/dids/self/sign").return_value = Response(
            200,
            json={
                "signature": {
                    "algorithm": "EdDSA",
                    "value": "signed-value",
                    "keyId": "",
                }
            },
        )

        def txn_callback(request: Request) -> Response:
            body = json.loads(request.content.decode())
            assert body["workstreamId"] == "wstr-123"
            assert body["sourceDid"] == "did:test:source"
            assert body["targetDid"] == "did:test:target"
            assert body["actorExternalId"] == "agent-1"
            assert body["actorExternalDisplayName"] == "Agent One"
            assert body["actorExternalSource"] == "crm"
            assert body["assigneeExternalId"] == "owner-2"
            assert body["assigneeExternalDisplayName"] == "Owner Two"
            assert body["assigneeExternalSource"] == "crm"
            assert body["signature"]["keyId"] == "did:test:source#keys-1"
            assert body["activeTimeSeconds"] == 0

            return Response(
                200,
                json={
                    "id": "txn-1",
                    "correlationId": "corr-1",
                    "workstreamId": "wstr-123",
                    "interactionId": "int-123",
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "sourceDid": "did:test:source",
                    "targetDid": "did:test:target",
                    "signature": {
                        "algorithm": "EdDSA",
                        "value": "signed-value",
                        "keyId": "did:test:source#keys-1",
                    },
                    "activeTimeSeconds": 0,
                    "payloadHash": body["payloadHash"],
                    "status": "received",
                },
            )

        txn_route = mock.post("/api/v1/transactions")
        txn_route.side_effect = txn_callback

        await client.init()

        req = TransactionRequest.new("corr-1", "int-123").with_payload_bytes(b'{"x":1}')
        req.actor_external_id = "agent-1"
        req.actor_external_display_name = "Agent One"
        req.actor_external_source = "crm"
        req.assignee_external_id = "owner-2"
        req.assignee_external_display_name = "Owner Two"
        req.assignee_external_source = "crm"
        req.active_time_seconds = 0

        txn = await client.submit_transaction(req)
        assert txn.id == "txn-1"
        assert txn.active_time_seconds == 0
        assert txn.status == "received"


@pytest.mark.asyncio
async def test_submit_transaction_manual_signature_when_self_sign_disabled() -> None:
    config = OperonConfig(
        client_id="client",
        client_secret="secret",
        base_url="https://example.com/api",
        token_url="https://example.com/oauth/token",
        disable_self_sign=True,
    )
    client = OperonClient(config)

    with respx.mock(base_url="https://example.com", assert_all_called=False) as mock:
        token_value = build_token(
            {"participant_did": "did:test:source", "workstream_id": "wstr-123"}
        )
        mock.post("/oauth/token").return_value = Response(
            200,
            json={"access_token": token_value, "expires_in": 300},
        )
        mock.get("/api/v1/interactions").return_value = Response(
            200,
            json={
                "data": [
                    {
                        "id": "int-123",
                        "workstreamId": "wstr-123",
                        "sourceParticipantId": "p-src",
                        "targetParticipantId": "p-dst",
                    }
                ]
            },
        )
        mock.get("/api/v1/participants").return_value = Response(
            200,
            json={
                "data": [
                    {"id": "p-src", "did": "did:test:source"},
                    {"id": "p-dst", "did": "did:test:target"},
                ]
            },
        )

        sign_route = mock.post("/api/v1/dids/self/sign")
        sign_route.return_value = Response(500)
        mock.post("/api/v1/transactions").return_value = Response(
            200,
            json={
                "id": "txn-2",
                "correlationId": "corr-2",
                "workstreamId": "wstr-123",
                "interactionId": "int-123",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "sourceDid": "did:test:source",
                "targetDid": "did:test:target",
                "signature": {
                    "algorithm": "EdDSA",
                    "value": "manual",
                    "keyId": "did:test:source#keys-1",
                },
                "payloadHash": "hash",
                "status": "received",
            },
        )

        req = (
            TransactionRequest.new("corr-2", "int-123")
            .with_payload_hash("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
            .with_signature(
                Signature(
                    algorithm="EdDSA",
                    value="manual",
                    keyId="did:test:source#keys-1",
                )
            )
        )
        req.source_did = "did:test:source"
        req.target_did = "did:test:target"

        txn = await client.submit_transaction(req)
        assert txn.id == "txn-2"
        assert sign_route.call_count == 0


@pytest.mark.asyncio
async def test_submit_transaction_uses_one_operation_token_and_omits_defaults() -> None:
    provider = RotatingProvider(
        [
            AccessToken(
                value="initial-token",
                participant_did="did:test:initial",
                workstream_id="wstr-123",
            ),
            AccessToken(
                value="catalog-token",
                participant_did="did:test:catalog",
                workstream_id="wstr-123",
            ),
            AccessToken(
                value=" operation-token ",
                participant_did=" did:test:operation ",
                workstream_id="wstr-123",
            ),
        ]
    )
    config = OperonConfig(token_provider=provider, base_url="https://example.com/api")
    client = OperonClient(config)
    payload = b'{"operation":true}'
    expected_hash = base64.urlsafe_b64encode(sha256(payload).digest()).decode().rstrip("=")
    authorization_headers: list[str] = []

    with respx.mock(base_url="https://example.com") as mock:
        mock.get("/api/v1/interactions").return_value = Response(
            200,
            json={
                "data": [
                    {
                        "id": "int-123",
                        "workstreamId": "wstr-123",
                        "sourceParticipantId": "p-src",
                        "targetParticipantId": "p-dst",
                    }
                ]
            },
        )
        mock.get("/api/v1/participants").return_value = Response(
            200,
            json={
                "data": [
                    {"id": "p-src", "did": "did:test:source"},
                    {"id": "p-dst", "did": "did:test:target"},
                ]
            },
        )

        def sign_callback(request: Request) -> Response:
            authorization_headers.append(request.headers["Authorization"])
            assert provider.calls == 3
            body = json.loads(request.content.decode())
            assert body["payloadHash"] == expected_hash
            assert "payloadData" not in body
            return Response(
                200,
                json={
                    "signature": {
                        "algorithm": "EdDSA",
                        "value": "signed-value",
                        "keyId": "",
                    }
                },
            )

        mock.post("/api/v1/dids/self/sign").side_effect = sign_callback

        def transaction_callback(request: Request) -> Response:
            authorization_headers.append(request.headers["Authorization"])
            assert provider.calls == 3
            body = json.loads(request.content.decode())
            assert body["payloadHash"] == expected_hash
            assert "payloadData" not in body
            omitted = {
                "interactionSourceCode",
                "roiClassification",
                "roiCost",
                "roiTime",
                "activeTimeSeconds",
                "state",
                "stateId",
                "stateLabel",
                "sourceCode",
                "sourceResourceType",
                "sourceResourceId",
                "roiBaseCost",
                "roiBaseTime",
                "roiCostSaving",
                "roiTimeSaving",
                "label",
                "tags",
                "actorExternalId",
                "actorExternalDisplayName",
                "actorExternalSource",
                "assigneeExternalId",
                "assigneeExternalDisplayName",
                "assigneeExternalSource",
                "customerId",
                "workspaceId",
                "createdBy",
            }
            assert omitted.isdisjoint(body)
            return Response(
                200,
                json={
                    "id": "txn-operation",
                    "correlationId": body["correlationId"],
                    "workstreamId": body["workstreamId"],
                    "interactionId": body["interactionId"],
                    "sourceDid": body["sourceDid"],
                    "targetDid": body["targetDid"],
                    "signature": body["signature"],
                    "payloadHash": body["payloadHash"],
                },
            )

        mock.post("/api/v1/transactions").side_effect = transaction_callback

        request = TransactionRequest.new("corr-operation", "int-123").with_payload_bytes(payload)
        transaction = await client.submit_transaction(request)

    assert transaction.id == "txn-operation"
    assert provider.calls == 3
    assert authorization_headers == ["Bearer operation-token", "Bearer operation-token"]


@pytest.mark.asyncio
async def test_submit_transaction_rejects_missing_did_on_current_operation_token() -> None:
    provider = RotatingProvider(
        [
            AccessToken(
                value="initial-token",
                participant_did="did:test:initial",
                workstream_id="wstr-123",
            ),
            AccessToken(
                value="catalog-token",
                participant_did="did:test:catalog",
                workstream_id="wstr-123",
            ),
            AccessToken(value="operation-token", workstream_id="wstr-123"),
        ]
    )
    config = OperonConfig(token_provider=provider, base_url="https://example.com/api")
    client = OperonClient(config)

    with respx.mock(base_url="https://example.com", assert_all_called=False) as mock:
        mock.get("/api/v1/interactions").return_value = Response(
            200,
            json={
                "data": [
                    {
                        "id": "int-123",
                        "workstreamId": "wstr-123",
                        "sourceParticipantId": "p-src",
                        "targetParticipantId": "p-dst",
                    }
                ]
            },
        )
        mock.get("/api/v1/participants").return_value = Response(
            200,
            json={
                "data": [
                    {"id": "p-src", "did": "did:test:source"},
                    {"id": "p-dst", "did": "did:test:target"},
                ]
            },
        )
        sign_route = mock.post("/api/v1/dids/self/sign")
        sign_route.return_value = Response(
            200,
            json={"signature": {"algorithm": "EdDSA", "value": "signed", "keyId": ""}},
        )
        mock.post("/api/v1/transactions").return_value = Response(
            200,
            json={
                "id": "unexpected",
                "correlationId": "corr-missing-did",
                "workstreamId": "wstr-123",
                "interactionId": "int-123",
                "sourceDid": "did:test:source",
                "targetDid": "did:test:target",
                "signature": {"algorithm": "EdDSA", "value": "signed", "keyId": ""},
                "payloadHash": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            },
        )

        request = TransactionRequest.new("corr-missing-did", "int-123").with_payload_bytes(
            b"missing-did"
        )
        with pytest.raises(
            ValidationError,
            match="participant DID unavailable on access token",
        ):
            await client.submit_transaction(request)

    assert provider.calls == 3
    assert sign_route.call_count == 0


@pytest.mark.asyncio
async def test_submit_transaction_rejects_negative_active_time_before_transport() -> None:
    provider = StaticProvider(
        AccessToken(
            value="operation-token",
            participant_did="did:test:source",
            workstream_id="wstr-123",
        )
    )
    client = OperonClient(OperonConfig(token_provider=provider, base_url="https://example.com/api"))
    request = (
        TransactionRequest.new("corr-negative", "int-123")
        .with_workstream_id("wstr-123")
        .with_source_did("did:test:source")
        .with_target_did("did:test:target")
        .with_payload_hash("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        .with_signature(Signature(algorithm="EdDSA", value="manual"))
    )
    request.active_time_seconds = -1

    with pytest.raises(ValidationError, match="ActiveTimeSeconds cannot be negative"):
        await client.submit_transaction(request)

    assert provider.calls == 0


@pytest.mark.asyncio
async def test_client_rejects_blank_provider_token_before_api_request() -> None:
    provider = StaticProvider(AccessToken(value="   "))
    client = OperonClient(OperonConfig(token_provider=provider, base_url="https://example.com/api"))

    with pytest.raises(ValidationError, match="token provider returned empty access token"):
        await client.init()

    assert provider.calls == 1


@pytest.mark.asyncio
async def test_client_surfaces_provider_error_unchanged() -> None:
    expected = RuntimeError("provider unavailable")
    client = OperonClient(
        OperonConfig(
            token_provider=FailingProvider(expected),
            base_url="https://example.com/api",
        )
    )

    with pytest.raises(RuntimeError) as caught:
        await client.init()

    assert caught.value is expected


@pytest.mark.asyncio
async def test_submit_transaction_preserves_api_error_details() -> None:
    provider = StaticProvider(
        AccessToken(
            value="operation-token",
            participant_did="did:test:source",
            workstream_id="wstr-123",
        )
    )
    client = OperonClient(
        OperonConfig(
            token_provider=provider,
            base_url="https://example.com/api",
            disable_self_sign=True,
        )
    )

    with respx.mock(base_url="https://example.com") as mock:
        mock.get("/api/v1/interactions").return_value = Response(
            200,
            json={
                "data": [
                    {
                        "id": "int-error",
                        "workstreamId": "wstr-123",
                        "sourceDid": "did:test:source",
                        "targetDid": "did:test:target",
                    }
                ]
            },
        )
        mock.get("/api/v1/participants").return_value = Response(200, json={"data": []})
        mock.post("/api/v1/transactions").return_value = Response(
            403,
            json={
                "code": "POLICY_DENIED",
                "message": "transaction denied by policy",
                "detail": {"policy": "transactions.write"},
            },
        )
        request = (
            TransactionRequest.new("corr-error", "int-error")
            .with_payload_hash("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
            .with_signature(Signature(algorithm="EdDSA", value="manual"))
        )

        with pytest.raises(ApiError) as caught:
            await client.submit_transaction(request)

    assert caught.value.status_code == 403
    assert caught.value.code == "POLICY_DENIED"
    assert str(caught.value) == "transaction denied by policy"
    assert caught.value.details == {"policy": "transactions.write"}


@pytest.mark.asyncio
async def test_generate_signature_headers_and_validate_signature_headers() -> None:
    config = OperonConfig(
        client_id="client",
        client_secret="secret",
        base_url="https://example.com/api",
        token_url="https://example.com/oauth/token",
        signing_algorithm="ES256",
    )
    client = OperonClient(config)

    payload = b'{"demo":true}'

    with respx.mock(base_url="https://example.com") as mock:
        token_value = build_token({"participant_did": "did:test:source"})
        mock.post("/oauth/token").return_value = Response(
            200,
            json={"access_token": token_value, "expires_in": 300},
        )

        mock.post("/api/v1/dids/self/sign").return_value = Response(
            200,
            json={
                "signature": {
                    "algorithm": "ES256",
                    "value": "sig-value",
                    "keyId": "did:test:source#keys-1",
                }
            },
        )

        mock.post("/api/v1/dids/did%3Atest%3Asource/signature/verify").return_value = Response(
            200,
            json={
                "status": "VALID",
                "message": "ok",
                "did": "did:test:source",
                "payloadHash": "placeholder",
                "algorithm": "ES256",
                "keyId": "did:test:source#keys-1",
            },
        )

        headers = await client.generate_signature_headers(payload)
        assert headers[HEADER_OPERON_DID] == "did:test:source"
        assert headers[HEADER_OPERON_SIGNATURE_ALGO] == "ES256"

        result = await client.validate_signature_headers(payload, headers)
        assert result.status == "VALID"


@pytest.mark.asyncio
async def test_validate_signature_headers_hash_mismatch() -> None:
    config = OperonConfig(
        client_id="client",
        client_secret="secret",
        base_url="https://example.com/api",
        token_url="https://example.com/oauth/token",
    )
    client = OperonClient(config)

    with respx.mock(base_url="https://example.com") as mock:
        token_value = build_token({"participant_did": "did:test:source"})
        mock.post("/oauth/token").return_value = Response(
            200,
            json={"access_token": token_value, "expires_in": 300},
        )

        with pytest.raises(ValidationError):
            await client.validate_signature_headers(
                b"payload",
                {
                    HEADER_OPERON_DID: "did:test:source",
                    HEADER_OPERON_PAYLOAD_HASH: "mismatch",
                    HEADER_OPERON_SIGNATURE: "sig",
                    HEADER_OPERON_SIGNATURE_KEY: "did:test:source#keys-1",
                    HEADER_OPERON_SIGNATURE_ALGO: "EdDSA",
                },
            )


@pytest.mark.asyncio
async def test_get_workstream_interactions_uses_token_workstream() -> None:
    config = OperonConfig(
        client_id="client",
        client_secret="secret",
        base_url="https://example.com/api",
        token_url="https://example.com/oauth/token",
    )
    client = OperonClient(config)

    with respx.mock(base_url="https://example.com") as mock:
        token_value = build_token(
            {"participant_did": "did:test:source", "workstream_id": "wstr-abc"}
        )
        mock.post("/oauth/token").return_value = Response(
            200,
            json={"access_token": token_value, "expires_in": 300},
        )
        mock.get("/api/v1/workstreams/wstr-abc/interactions").return_value = Response(
            200,
            json={
                "interactions": [
                    {
                        "id": "int-1",
                        "workstreamId": "wstr-abc",
                        "sourceCode": "CLAIM-REVIEW",
                    }
                ],
                "totalCount": 1,
                "page": 1,
                "pageSize": 1000,
                "hasMore": False,
            },
        )

        response = await client.get_workstream_interactions()
        assert len(response.interactions) == 1
        assert response.interactions[0].id == "int-1"
        assert response.interactions[0].source_code == "CLAIM-REVIEW"
        interaction = response.find_interaction_by_source_code("claim-review")
        assert interaction is not None
        assert interaction.id == "int-1"


@pytest.mark.asyncio
async def test_reference_cache_reloads_when_token_workstream_changes() -> None:
    provider = RotatingProvider(
        [
            AccessToken(value="init-one", workstream_id=" workstream-one "),
            AccessToken(value="catalog-one", workstream_id=" workstream-one "),
            AccessToken(value="init-two", workstream_id=" workstream-two "),
            AccessToken(value="catalog-two", workstream_id=" workstream-two "),
        ]
    )
    client = OperonClient(OperonConfig(token_provider=provider, base_url="https://example.com/api"))
    catalog_bearers: list[str] = []

    with respx.mock(base_url="https://example.com") as mock:

        def interactions_callback(request: Request) -> Response:
            bearer = request.headers["Authorization"]
            catalog_bearers.append(bearer)
            interaction_id = "int-one" if bearer == "Bearer catalog-one" else "int-two"
            return Response(200, json={"data": [{"id": interaction_id}]})

        def participants_callback(request: Request) -> Response:
            catalog_bearers.append(request.headers["Authorization"])
            return Response(200, json={"data": []})

        interactions_route = mock.get("/api/v1/interactions")
        interactions_route.side_effect = interactions_callback
        participants_route = mock.get("/api/v1/participants")
        participants_route.side_effect = participants_callback

        first = await client.interactions()
        second = await client.interactions()

    await client.aclose()
    assert [item.id for item in first] == ["int-one"]
    assert [item.id for item in second] == ["int-two"]
    assert interactions_route.call_count == 2
    assert participants_route.call_count == 2
    assert catalog_bearers == [
        "Bearer catalog-one",
        "Bearer catalog-one",
        "Bearer catalog-two",
        "Bearer catalog-two",
    ]
    assert provider.calls == 4


@pytest.mark.asyncio
async def test_reference_cache_does_not_reuse_blank_token_scope() -> None:
    provider = RotatingProvider(
        [
            AccessToken(value="opaque-init-one"),
            AccessToken(value="opaque-catalog-one"),
            AccessToken(value="opaque-init-two"),
            AccessToken(value="opaque-catalog-two"),
        ]
    )
    client = OperonClient(OperonConfig(token_provider=provider, base_url="https://example.com/api"))
    catalog_bearers: list[str] = []

    with respx.mock(base_url="https://example.com") as mock:

        def interactions_callback(request: Request) -> Response:
            bearer = request.headers["Authorization"]
            catalog_bearers.append(bearer)
            interaction_id = (
                "opaque-int-one" if bearer == "Bearer opaque-catalog-one" else "opaque-int-two"
            )
            return Response(200, json={"data": [{"id": interaction_id}]})

        def participants_callback(request: Request) -> Response:
            catalog_bearers.append(request.headers["Authorization"])
            return Response(200, json={"data": []})

        interactions_route = mock.get("/api/v1/interactions")
        interactions_route.side_effect = interactions_callback
        participants_route = mock.get("/api/v1/participants")
        participants_route.side_effect = participants_callback

        first = await client.interactions()
        second = await client.interactions()

    await client.aclose()
    assert [item.id for item in first] == ["opaque-int-one"]
    assert [item.id for item in second] == ["opaque-int-two"]
    assert interactions_route.call_count == 2
    assert participants_route.call_count == 2
    assert catalog_bearers == [
        "Bearer opaque-catalog-one",
        "Bearer opaque-catalog-one",
        "Bearer opaque-catalog-two",
        "Bearer opaque-catalog-two",
    ]
    assert provider.calls == 4


@pytest.mark.asyncio
async def test_client_workstream_state_catalog_preserves_all_fields() -> None:
    provider = StaticProvider(AccessToken(value="workstream-token", workstream_id="wstr-state"))
    client = OperonClient(OperonConfig(token_provider=provider, base_url="https://example.com/api"))

    with respx.mock(base_url="https://example.com") as mock:
        mock.get("/api/v1/workstreams/wstr-state").return_value = Response(
            200,
            json={
                "id": "wstr-state",
                "defaultStateId": "state-review",
                "states": [
                    {
                        "id": "state-review",
                        "name": "Review",
                        "status": "active",
                        "sourceCode": "REVIEW",
                        "slaClockStart": True,
                        "slaClockStop": False,
                    }
                ],
            },
        )

        workstream = await client.get_workstream()

    assert workstream.default_state_id == "state-review"
    assert len(workstream.states) == 1
    assert workstream.states[0].source_code == "REVIEW"
    assert workstream.states[0].sla_clock_start is True
    assert workstream.states[0].sla_clock_stop is False


def test_workstream_state_helpers_follow_normalized_first_match_semantics() -> None:
    first = WorkstreamState(
        id=" state-review ",
        name=" Review ",
        status=" ACTIVE ",
        sourceCode=" REVIEW-CODE ",
        slaClockStart=True,
    )
    duplicate = WorkstreamState(
        id="STATE-REVIEW",
        name="REVIEW",
        status="inactive",
        sourceCode="review-code",
        slaClockStop=True,
    )
    complete = WorkstreamState(
        id="state-complete",
        name="Complete",
        status="active",
        sourceCode="COMPLETE",
        slaClockStop=True,
    )
    workstream = Workstream(
        id="wstr-state",
        defaultStateId=" STATE-COMPLETE ",
        states=[first, duplicate, complete],
    )

    assert workstream.find_state(" STATE-REVIEW ") is first
    assert workstream.find_state_by_name("review") is first
    assert workstream.find_state_by_source_code(" review-code ") is first
    assert workstream.find_state("") is None
    assert workstream.find_state_by_name("missing") is None
    assert workstream.find_state_by_source_code("   ") is None
    assert workstream.default_state() is complete

    active = workstream.active_states()
    assert [state.id for state in active] == [" state-review ", "state-complete"]
    active[0].name = "Changed"
    active.append(duplicate)
    assert workstream.states[0].name == " Review "
    assert len(workstream.states) == 3


def test_workstream_state_default_helper_never_invents_a_default() -> None:
    state = WorkstreamState(id="state-1", name="Open", status="active")

    assert Workstream(id="wstr-empty", states=[state]).default_state() is None
    assert (
        Workstream(
            id="wstr-missing",
            defaultStateId="state-missing",
            states=[state],
        ).default_state()
        is None
    )


def test_workstream_state_models_are_public() -> None:
    assert operon_sdk.Workstream is Workstream
    assert operon_sdk.WorkstreamState is WorkstreamState


@pytest.mark.asyncio
async def test_heartbeat_forces_token_refresh_on_401() -> None:
    config = OperonConfig(
        client_id="client",
        client_secret="secret",
        base_url="https://example.com/api",
        token_url="https://example.com/oauth/token",
        session_heartbeat_interval=0.05,
        session_heartbeat_timeout=0.1,
    )
    client = OperonClient(config)

    with respx.mock(base_url="https://example.com") as mock:
        token_route = mock.post("/oauth/token")
        token_route.side_effect = [
            Response(
                200,
                json={
                    "access_token": build_token({"participant_did": "did:test:heartbeat"}),
                    "expires_in": 300,
                },
            ),
            Response(
                200,
                json={
                    "access_token": build_token({"participant_did": "did:test:refresh"}),
                    "expires_in": 300,
                },
            ),
        ]

        heartbeat_route = mock.get("/api/v1/session/heartbeat")

        async def heartbeat_side_effect(_request: Request) -> Response:
            if heartbeat_route.call_count == 0:
                return Response(401, json={"code": "SESSION_EXPIRED"})
            return Response(200, json={"status": "ok"})

        heartbeat_route.side_effect = heartbeat_side_effect

        await client.init()
        await asyncio.sleep(0.2)
        await client.aclose()

    assert token_route.call_count >= 2


@pytest.mark.asyncio
async def test_heartbeat_starts_immediately() -> None:
    provider = StaticProvider(AccessToken(value="heartbeat-token"))
    client = OperonClient(
        OperonConfig(
            token_provider=provider,
            base_url="https://example.com/api",
            session_heartbeat_interval=60.0,
        )
    )
    heartbeat_received = asyncio.Event()

    with respx.mock(base_url="https://example.com") as mock:

        async def heartbeat_callback(_request: Request) -> Response:
            heartbeat_received.set()
            return Response(200, json={"status": "ok"})

        heartbeat_route = mock.get("/api/v1/session/heartbeat")
        heartbeat_route.side_effect = heartbeat_callback

        await client.init()
        await asyncio.wait_for(heartbeat_received.wait(), timeout=0.2)

    await client.aclose()
    assert heartbeat_route.call_count == 1


@pytest.mark.asyncio
async def test_heartbeat_uses_optional_force_refresh_without_retrying_request() -> None:
    provider = RefreshingProvider(AccessToken(value="heartbeat-token"))
    client = OperonClient(
        OperonConfig(
            token_provider=provider,
            base_url="https://example.com/api",
            session_heartbeat_interval=60.0,
        )
    )

    with respx.mock(base_url="https://example.com") as mock:
        heartbeat_route = mock.get("/api/v1/session/heartbeat")
        heartbeat_route.return_value = Response(401, json={"code": "SESSION_EXPIRED"})

        await client._perform_heartbeat()

    await client.aclose()
    assert heartbeat_route.call_count == 1
    assert provider.calls == 1
    assert provider.refresh_calls == 1


@pytest.mark.asyncio
async def test_heartbeat_falls_back_to_normal_acquisition_without_retrying_request() -> None:
    provider = StaticProvider(AccessToken(value="heartbeat-token"))
    client = OperonClient(
        OperonConfig(
            token_provider=provider,
            base_url="https://example.com/api",
            session_heartbeat_interval=60.0,
        )
    )

    with respx.mock(base_url="https://example.com") as mock:
        heartbeat_route = mock.get("/api/v1/session/heartbeat")
        heartbeat_route.return_value = Response(401, json={"code": "SESSION_EXPIRED"})

        await client._perform_heartbeat()

    await client.aclose()
    assert heartbeat_route.call_count == 1
    assert provider.calls == 2


def test_movement_interaction_type_is_public_and_retained() -> None:
    assert operon_sdk.INTERACTION_TYPE_MOVEMENT == "movement"
    interaction = InteractionSummary.model_validate({"id": "int-movement", "type": "movement"})

    assert interaction.type == operon_sdk.INTERACTION_TYPE_MOVEMENT
