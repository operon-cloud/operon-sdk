# Operon Python SDK

Asynchronous Python client for Operon transaction, Workstream, signature, and
session APIs. Requires Python 3.10 or newer.

## Installation

```bash
pip install operon-sdk==1.4.2
```

## Client Credentials

```python
import asyncio
import os

from operon_sdk import OperonClient, OperonConfig


async def main() -> None:
    config = OperonConfig(
        client_id=os.environ["OPERON_CLIENT_ID"],
        client_secret=os.environ["OPERON_CLIENT_SECRET"],
    )
    async with OperonClient(config) as client:
        await client.init()


asyncio.run(main())
```

## Injected Provider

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


client = OperonClient(
    OperonConfig(token_provider=ServiceTokenProvider())
)
```

Provider mode cannot include client ID, client secret, token URL, scope, or
audience settings. Provider implementations own caching and refresh;
`force_refresh` is an optional heartbeat capability. For each
`submit_transaction` call, the SDK enriches interaction metadata, selects one
operation token, and reuses it for managed signing and transaction creation.

## State And Transaction Data

```python
from operon_sdk import INTERACTION_TYPE_MOVEMENT
from operon_sdk.models import TransactionRequest

workstream = await client.get_workstream()
state = workstream.find_state_by_source_code("READY_FOR_REVIEW")
if state is None:
    raise RuntimeError("state mapping not configured")

request = TransactionRequest.new("case-123", "int-review")
request.state_id = state.id
request.state_label = state.name
request.active_time_seconds = 37
request.with_payload_bytes(b'{"caseId":"case-123"}')

transaction = await client.submit_transaction(request)

catalog = await client.get_workstream_interactions()
movements = [
    interaction
    for interaction in catalog.interactions
    if interaction.type == INTERACTION_TYPE_MOVEMENT
]
```

`sourceCode` belongs to Workstream configuration; submit the resolved
`state_id`, not the source code. Active time must be non-negative. Payload
bytes are hashed locally with SHA-256, and only `payloadHash` is sent over the
transaction wire.

## Additional APIs

- `get_workstream_interactions` and `get_workstream_participants`
- `generate_signature_headers` and `validate_signature_headers`
- PAT helpers such as `submit_transaction_with_pat` and `fetch_workstream`
- `validate_session` and optional session heartbeat configuration

## Development

```bash
cd python/operon_sdk
python -m venv .venv
source .venv/bin/activate
pip install -e .[dev]
pytest
black --check .
isort --check-only .
mypy .
```

Licensed under Apache-2.0.
