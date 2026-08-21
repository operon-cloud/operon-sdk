# Operon Rust SDK

Rust 1.75+ client for Operon transaction, Workstream, signature, and session
APIs.

## Installation

```toml
[dependencies]
operon-sdk = "1.5.0"
async-trait = "0.1"
```

## Client Credentials

```rust
use operon_sdk::{OperonClient, OperonConfig};

let config = OperonConfig::builder()
    .client_id(std::env::var("OPERON_CLIENT_ID")?)
    .client_secret(std::env::var("OPERON_CLIENT_SECRET")?)
    .build()?;

let client = OperonClient::new(config)?;
client.init().await?;
```

## Injected Provider

```rust
use std::sync::Arc;

use async_trait::async_trait;
use operon_sdk::{AccessToken, OperonClient, OperonConfig, OperonError, TokenProvider};

struct ServiceTokenProvider;

#[async_trait]
impl TokenProvider for ServiceTokenProvider {
    async fn token(&self) -> Result<AccessToken, OperonError> {
        token_service::get_scoped_token().await
    }

    async fn force_refresh(&self) -> Result<AccessToken, OperonError> {
        token_service::refresh_scoped_token().await
    }
}

let config = OperonConfig::builder()
    .token_provider(Arc::new(ServiceTokenProvider))
    .build()?;
let client = OperonClient::new(config)?;
```

Provider mode cannot include client ID, client secret, token URL, scope, or
audience settings. Providers own token caching and refresh; `force_refresh`
has a default implementation and need not be overridden. For each
`submit_transaction` call, the SDK enriches interaction metadata, selects one
operation token, and reuses it for managed signing and transaction creation.

## State And Transaction Data

```rust
use operon_sdk::models::{TransactionRequest, INTERACTION_TYPE_MOVEMENT};
use operon_sdk::OperonError;

let workstream = client.get_workstream(None).await?;
let state = workstream
    .find_state_by_source_code("READY_FOR_REVIEW")
    .ok_or_else(|| OperonError::validation("state mapping not configured"))?;

let catalog = client.get_workstream_interactions(None).await?;
let interaction = catalog
    .find_interaction_by_source_code("CLAIM_REVIEWED")
    .ok_or_else(|| OperonError::validation(
        "interaction mapping not configured"
    ))?;

let request = TransactionRequest::new("case-123", interaction.id.clone())?
    .with_state_id(state.id.clone())
    .with_state_label(state.name.clone())
    .with_active_time_seconds(37)
    .with_payload_bytes(br#"{"caseId":"case-123"}"#);

let transaction = client.submit_transaction(request).await?;

let movements = catalog
    .interactions
    .iter()
    .filter(|catalog_interaction| {
        catalog_interaction.r#type.as_deref() == Some(INTERACTION_TYPE_MOVEMENT)
    });
```

`WorkstreamInteraction::source_code` exposes interaction configuration; resolve
it with `WorkstreamInteractionsResponse::find_interaction_by_source_code`.
State `sourceCode` resolves to `stateId`; interaction `sourceCode` resolves to
`interactionId`. Neither source code belongs in transaction JSON. Active time
must be non-negative. Payload bytes are hashed locally with SHA-256, and only
`payloadHash` is sent over the transaction wire. Successful helper lookup can
still be rejected by Client API for status or membership reasons.

The helper searches the complete interaction catalog returned by the fetch at
that point in time, without filtering by status. Cloned Workstreams preserve
configured source codes but receive new interaction IDs.

Direct interaction-ID integration remains supported. The lookup does not
cache IDs; callers choose when to fetch or refresh the catalog. Interaction
source codes are intended to be stable integration configuration, but an
administrator changing or clearing one can break code-based resolution.

## Additional APIs

- `get_workstream_interactions` and `get_workstream_participants`
- Signature generation and validation methods on `OperonClient`
- PAT helpers such as `submit_transaction_with_pat` and `fetch_workstream`
- `validate_session` and optional session heartbeat configuration

## Development

```bash
cd rust/operon-sdk
cargo fmt --check
cargo test --locked
cargo clippy --all-targets --all-features -- -D warnings
cargo package --allow-dirty
```

Licensed under Apache-2.0.
