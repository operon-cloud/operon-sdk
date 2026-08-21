# Operon Python SDK

Asynchronous Python client for Operon transaction, Workstream, signature, and
session APIs. Requires Python 3.10 or newer.

## Installation

```bash
pip install operon-sdk==1.5.0
```

## Complete quickstart

Set `OPERON_CLIENT_ID` and `OPERON_CLIENT_SECRET`, then run this complete async
example to resolve configured source codes and submit a transaction.

```python
import asyncio

from operon_sdk import OperonClient, OperonConfig
from operon_sdk.models import TransactionRequest


async def main() -> None:
    config = OperonConfig.from_env()
    async with OperonClient(config) as client:
        await client.init()

        workstream = await client.get_workstream()
        state = workstream.find_state_by_source_code("READY_FOR_REVIEW")
        if state is None:
            raise RuntimeError("state mapping not configured")

        catalog = await client.get_workstream_interactions()
        interaction = catalog.find_interaction_by_source_code("CLAIM_REVIEWED")
        if interaction is None:
            raise RuntimeError("interaction mapping not configured")

        request = TransactionRequest.new("case-123", interaction.id)
        request.state_id = state.id
        request.state_label = state.name
        request.active_time_seconds = 37
        request.with_payload_bytes(b'{"caseId":"case-123"}')

        transaction = await client.submit_transaction(request)
        print(transaction.id)


asyncio.run(main())
```

When omitted, the Workstream ID comes from the authenticated token context. The
optional `workstream_id` arguments on `get_workstream`,
`get_workstream_interactions`, and `get_workstream_participants` are explicit
overrides. The async context manager awaits client cleanup on both success and
error paths.

## Authentication alternatives

### Injected token provider

Use a provider when your application already obtains scoped access tokens.

```python
from operon_sdk import AccessToken, OperonClient, OperonConfig


class ServiceTokenProvider:
    async def get_token(self) -> AccessToken:
        token = await token_service.get_scoped_token()
        return AccessToken(
            value=token.value,
            expires_at=token.expires_at,
            participant_did=token.participant_did,
            workstream_id=token.workstream_id,
        )

    async def force_refresh(self) -> AccessToken:
        token = await token_service.refresh_scoped_token()
        return AccessToken(value=token.value, expires_at=token.expires_at)


client = OperonClient(OperonConfig(token_provider=ServiceTokenProvider()))
```

`token_service` represents the application's token source. Provider mode cannot
be combined with client ID, client secret, token URL, scope, or audience
settings. The provider owns token acquisition, caching, and refresh while the
SDK uses its returned token for the same operations shown in the quickstart.
`force_refresh` is optional and supports heartbeat refresh behavior.

### Personal access token (PAT)

Use a PAT with standalone helpers to fetch Workstream metadata and catalogs
without constructing an `OperonClient`.

```python
import os

from operon_sdk import WorkstreamDataConfig, fetch_workstream

pat = os.environ["OPERON_PAT"]
workstream = await fetch_workstream(WorkstreamDataConfig(), pat)
```

Treat a PAT as a secret, scope it narrowly, and rotate it before its configured
lifetime expires. Your application owns PAT storage and lifetime; a long-lived
PAT is not required for production authentication. The complete PAT submission
recipe appears below.

## Cookbook

These recipes assume `client` is initialized unless they explicitly use
standalone PAT helpers.

### Refresh catalogs and resolve source codes

Use fresh Workstream and interaction catalogs when administrator-managed
configuration can change.

```python
workstream = await client.get_workstream()
state = workstream.find_state_by_source_code("READY_FOR_REVIEW")
if state is None:
    raise RuntimeError("state mapping not configured")

catalog = await client.get_workstream_interactions()
interaction = catalog.find_interaction_by_source_code("CLAIM_REVIEWED")
if interaction is None:
    raise RuntimeError("interaction mapping not configured")
```

The returned state and interaction IDs are the current values to submit.
Cloned Workstreams can retain source codes while receiving different generated
IDs, so refresh after administrative changes and fail clearly instead of using
a stale fallback. The client interaction catalog is complete at fetch time.

### Submit with known IDs

Use direct IDs when your integration already owns authoritative state and
interaction IDs.

```python
known_state_id = "state-owned-by-my-application"
known_interaction_id = "interaction-owned-by-my-application"

request = TransactionRequest.new("case-123", known_interaction_id)
request.state_id = known_state_id
request.active_time_seconds = 37
request.with_payload_bytes(b'{"caseId":"case-123"}')

transaction = await client.submit_transaction(request)
print(transaction.id)
```

This submits the application-owned IDs directly. Direct-ID submission remains
supported and is not deprecated; the caller is responsible for keeping those
IDs aligned with the intended Workstream.

### Fetch and filter movement interactions

Use the interaction catalog to select movement-type interactions for distinct
application behavior.

```python
from operon_sdk import INTERACTION_TYPE_MOVEMENT

catalog = await client.get_workstream_interactions()
movements = [
    interaction
    for interaction in catalog.interactions
    if interaction.type == INTERACTION_TYPE_MOVEMENT
]
```

`movements` contains every fetched movement interaction for the selected
Workstream. Filtering is client-side and does not establish membership or
submission eligibility.

### Fetch Workstream participants

Use the participant catalog when you need to inspect configured participant IDs
and DIDs.

```python
participants = await client.get_workstream_participants()
for participant in participants.participants:
    print(participant.id, participant.did)
```

Each returned item exposes its server-provided ID and DID for application
selection. Do not invent a participant identity or infer a DID without resolving
the returned catalog data.

### Generate and validate signatures

Use signature headers to authenticate the exact canonical payload bytes without
submitting a transaction.

```python
payload = b'{"caseId":"case-123"}'
headers = await client.generate_signature_headers(payload)
validation = await client.validate_signature_headers(payload, headers)
print(validation.status)
```

Validation first compares the supplied payload hash with a locally computed
SHA-256 hash, then sends the raw payload bytes to the Operon
signature-verification endpoint. The bytes must remain identical because
whitespace or serialization changes the hash; neither operation submits a
transaction.

### Validate a session and configure heartbeat

Use PAT session validation independently from heartbeat configuration for a
long-lived client.

```python
import os

from operon_sdk import (
    OperonClient,
    OperonConfig,
    SessionValidationConfig,
    validate_session,
)

session = await validate_session(
    SessionValidationConfig(),
    os.environ["OPERON_PAT"],
)
print(session.participant_did)

heartbeat_config = OperonConfig(
    client_id=os.environ["OPERON_CLIENT_ID"],
    client_secret=os.environ["OPERON_CLIENT_SECRET"],
    session_heartbeat_interval=30.0,
)
async with OperonClient(heartbeat_config) as heartbeat_client:
    await heartbeat_client.init()
```

`validate_session` checks the supplied PAT once. A positive
`session_heartbeat_interval` starts client heartbeat during `init`; leaving the
async context stops that heartbeat task and closes the client's internally
created HTTP client.

### Submit using PAT helpers

Use this standalone flow when a caller-owned PAT authenticates signing and
submission without constructing an `OperonClient`.

```python
import os
from base64 import urlsafe_b64encode
from hashlib import sha256

from operon_sdk import (
    ClientAPIConfig,
    WorkstreamDataConfig,
    fetch_workstream,
    fetch_workstream_interactions,
    fetch_workstream_participants,
    sign_hash_with_pat,
    submit_transaction_with_pat,
)
from operon_sdk.models import ALGORITHM_ED25519, TransactionRequest

pat = os.environ["OPERON_PAT"]
data_config = WorkstreamDataConfig()

workstream = await fetch_workstream(data_config, pat)
state = workstream.find_state_by_source_code("READY_FOR_REVIEW")
if state is None:
    raise RuntimeError("state mapping not configured")

catalog = await fetch_workstream_interactions(data_config, pat)
interaction = catalog.find_interaction_by_source_code("CLAIM_REVIEWED")
if interaction is None:
    raise RuntimeError("interaction mapping not configured")

participants = await fetch_workstream_participants(data_config, pat)
if participants.has_more:
    raise RuntimeError(
        "participant catalog is incomplete; cannot resolve interaction target DID"
    )
if not interaction.target_participant_id.strip():
    raise RuntimeError("interaction target participant is not configured")
target_participant = next(
    (
        participant
        for participant in participants.participants
        if participant.id == interaction.target_participant_id
    ),
    None,
)
if target_participant is None or not target_participant.did.strip():
    raise RuntimeError("interaction target participant DID is not configured")

payload = b'{"caseId":"case-123"}'
payload_hash = urlsafe_b64encode(sha256(payload).digest()).decode().rstrip("=")
signature = await sign_hash_with_pat(
    ClientAPIConfig(),
    pat,
    payload_hash,
    ALGORITHM_ED25519,
)

request = TransactionRequest.new("case-123", interaction.id)
request.target_did = target_participant.did
request.state_id = state.id
request.state_label = state.name
request.active_time_seconds = 37
request.with_payload_bytes(payload)
request.with_signature(signature)

transaction = await submit_transaction_with_pat(ClientAPIConfig(), pat, request)
print(transaction.id)
```

The PAT supplies omitted source DID and Workstream context. A public
`WorkstreamInteraction` exposes `target_participant_id`, not `target_did`, so
the recipe refuses an incomplete participant catalog before lookup and maps the
target participant ID to a returned DID. It then signs and submits the locally
computed, unpadded base64url SHA-256 payload hash.

## Lookup and submission behavior

`find_state_by_source_code` and `find_interaction_by_source_code` trim the input
and configured catalog values, compare case-insensitively, and return the first
match. Lookup does not filter by status: active, inactive, archived, missing,
and future status values remain discoverable. Blank or unknown source codes
return `None`.

The client interaction catalog is complete at fetch time. `sourceCode` is
discovery metadata and must never be serialized in a transaction request; only
the resolved platform state and interaction IDs are submitted. Successful
lookup does not bypass server-side Workstream membership, ownership, or
eligibility checks because the server remains authoritative.

Administrators can change or clear mappings, so refresh catalogs after those
changes and fail clearly instead of silently using a stale ID. Direct-ID
submission remains supported for application-owned authoritative IDs.

Payload bytes are hashed locally with SHA-256, and only `payloadHash` is sent on
the transaction wire. Signature validation separately sends the raw payload
bytes to the Operon verification endpoint after the local hash check.
`active_time_seconds` must be non-negative.

## API summary

- `OperonConfig.from_env`, `OperonClient`, `init`, `get_workstream`,
  `get_workstream_interactions`, `get_workstream_participants`, and
  `submit_transaction` are the primary client APIs.
- `find_state_by_source_code` and `find_interaction_by_source_code` resolve
  discovery metadata to platform IDs.
- `generate_signature_headers` and `validate_signature_headers` create and
  verify Operon signature headers over bytes.
- `validate_session` validates a PAT; `session_heartbeat_interval` configures
  managed heartbeat after client initialization.
- `fetch_workstream`, `fetch_workstream_interactions`,
  `fetch_workstream_participants`, `sign_hash_with_pat`, and
  `submit_transaction_with_pat` are standalone caller-owned PAT helpers.

## Development and packaging

Run the package checks from `python/operon_sdk`.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e '.[dev]'
pytest
black --check .
isort --check-only .
mypy .
```

The package is released as `operon-sdk==1.5.0`. These commands install and
verify the local package; they do not publish it.

Licensed under Apache-2.0.
