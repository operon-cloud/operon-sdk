# Operon Python SDK

Asynchronous Python client for Operon transaction, Workstream, and signature
APIs. Requires Python 3.10 or newer.

## Installation

```bash
pip install operon-sdk==1.5.0
```

## Complete quickstart

See
[Reuse one client and submit in the Console guide](https://console.operon.cloud/getting-started-guide#sdk-integration)
for the setup and lifecycle behind this example.

Set `OPERON_CLIENT_ID` and `OPERON_CLIENT_SECRET`. Put both blocks below in the
same Python module.

### 1. Create one reusable client

```python
import asyncio

from operon_sdk import OperonClient, OperonConfig
from operon_sdk.models import TransactionRequest


async def main() -> None:
    config = OperonConfig.from_env()
    client = OperonClient(config)
    await client.init()

    try:
        await submit_claim_review(client)
    finally:
        # In a long-running service, move this to application shutdown.
        await client.aclose()
```

### 2. Submit transactions with the reusable client

Call this operation whenever work is completed; do not construct another
`OperonClient` inside it.

```python
async def submit_claim_review(client: OperonClient) -> None:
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
overrides. The standalone example closes the client on both success and error
paths.

## Authentication

External integrations use Operon-issued client credentials. The SDK exchanges
them for short-lived access tokens and manages renewal. Store credentials in a
server-side secret manager; never embed them in browser or mobile code.
Create the scoped M2M client as described in
[Activate and connect](https://console.operon.cloud/getting-started-guide#activate-and-connect).

## Client lifecycle

Create one `OperonClient` per Operon credential configuration and reuse it for
the application's async lifetime. Call `init` once during startup to surface
authentication errors early. Client operations also initialize lazily, so do
not create or initialize a client for every request or transaction. The client
caches and renews access tokens automatically. Call `aclose` once during
application shutdown. In serverless code, create the client outside the handler
within the shared event-loop lifecycle; use separate clients for separate
credential sets.

## Cookbook

These recipes assume `client` is initialized.

### Resolve state and interaction code names to platform IDs

Configure and maintain these mappings using
[Source Codes in the Console guide](https://console.operon.cloud/getting-started-guide#source-codes).

Use configured `source_code` code names to discover the current Operon platform
IDs. States are included in the Workstream response; interactions are returned
by a separate catalog call. Refresh both when administrator-managed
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

The returned `state_id` and `interaction_id` values are the current platform IDs
to submit. Cloned Workstreams can retain code names while receiving different
generated IDs, so refresh after administrative changes and fail clearly instead
of using a stale fallback. The client interaction catalog is complete at fetch
time.

### Submit using platform ID values

Use this when your integration configuration already stores the current
Workstream's Operon-generated state and interaction platform IDs. Do not place
state or interaction code names in the ID fields.

```python
platform_state_id = "state-id-from-operon"
platform_interaction_id = "interaction-id-from-operon"

request = TransactionRequest.new("case-123", platform_interaction_id)
request.state_id = platform_state_id
request.active_time_seconds = 37
request.with_payload_bytes(b'{"caseId":"case-123"}')

transaction = await client.submit_transaction(request)
print(transaction.id)
```

This skips code-name lookup and submits the platform ID values directly. The
integration is responsible for keeping stored IDs aligned with the intended
Workstream configuration.

### Fetch and filter Workstream states

The state catalog is part of the Workstream response; there is no separate
state-catalog request.

```python
workstream = await client.get_workstream()
for state in workstream.active_states():
    print(state.id, state.name)
```

`active_states` filters locally and preserves Workstream order. Fetch the
Workstream again when state configuration may have changed.

### Fetch and filter Workstream interactions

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
submission remains supported when the integration stores current platform IDs
for the intended Workstream.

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
