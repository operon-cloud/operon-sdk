# Operon Rust SDK

Rust 1.75+ client for Operon transaction, Workstream, signature, and session APIs.

## Installation

Add the SDK, its token-provider macro dependency, and Tokio for the runnable quickstart:

```toml
[dependencies]
operon-sdk = "1.5.0"
async-trait = "0.1"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

## Complete quickstart

Set `OPERON_CLIENT_ID` and `OPERON_CLIENT_SECRET`, then run this complete
program to resolve current source-code mappings and submit a transaction:

```rust,no_run
use std::error::Error;

use operon_sdk::models::TransactionRequest;
use operon_sdk::{OperonClient, OperonConfig, OperonError};

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let config = OperonConfig::builder()
        .client_id(std::env::var("OPERON_CLIENT_ID")?)
        .client_secret(std::env::var("OPERON_CLIENT_SECRET")?)
        .build()?;
    let client = OperonClient::new(config)?;

    let result: Result<_, OperonError> = async {
        client.init().await?;

        let workstream = client.get_workstream(None).await?;
        let state = workstream
            .find_state_by_source_code("READY_FOR_REVIEW")
            .ok_or_else(|| OperonError::validation("state mapping not configured"))?;

        let catalog = client.get_workstream_interactions(None).await?;
        let interaction = catalog
            .find_interaction_by_source_code("CLAIM_REVIEWED")
            .ok_or_else(|| OperonError::validation("interaction mapping not configured"))?;

        let request = TransactionRequest::new("case-123", interaction.id.clone())?
            .with_state_id(state.id.clone())
            .with_state_label(state.name.clone())
            .with_active_time_seconds(37)
            .with_payload_bytes(br#"{"caseId":"case-123"}"#);

        client.submit_transaction(request).await
    }
    .await;

    client.close().await;
    let transaction = result?;
    println!("{}", transaction.id);
    Ok(())
}
```

Passing `None` to the Workstream and catalog methods uses the authenticated
token's Workstream context; `Some(workstream_id)` is an explicit override. The
single client remains alive from initialization through submission. The result
block preserves any SDK error until after `close().await` has stopped heartbeat
work and cleared provider state. Rust `close` returns `()`, so there is no
separate cleanup error to overwrite the operation result.

## Authentication alternatives

### Injected token provider

Use an injected provider when your application already acquires scoped access tokens:

```rust,ignore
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

`token_service` represents the application's token source. The caller owns
token acquisition, caching, and refresh while the SDK uses each returned token
for the same operations as the quickstart. `force_refresh` is optional.
Provider mode cannot include client ID, client secret, token URL, scope, or
audience settings.

### Personal access token (PAT)

Use a caller-owned PAT with standalone helpers to fetch Workstream metadata and
catalogs without constructing an `OperonClient`:

```rust,ignore
use operon_sdk::{fetch_workstream, WorkstreamDataConfig};

let pat = std::env::var("OPERON_PAT")?;
let workstream = fetch_workstream(&WorkstreamDataConfig::default(), &pat, None).await?;
```

Treat a PAT as a secret, scope it narrowly, and rotate it before its configured
lifetime expires. A long-lived PAT is not required for production
authentication. The complete PAT signing and submission recipe appears below.

## Cookbook

These recipes assume an initialized `client` unless they explicitly use standalone PAT helpers.

### Refresh catalogs and resolve source codes

Use fresh Workstream and interaction catalogs when administrator-managed configuration can change.

```rust,ignore
let workstream = client.get_workstream(None).await?;
let state = workstream
    .find_state_by_source_code("READY_FOR_REVIEW")
    .ok_or_else(|| OperonError::validation("state mapping not configured"))?;

let catalog = client.get_workstream_interactions(None).await?;
let interaction = catalog
    .find_interaction_by_source_code("CLAIM_REVIEWED")
    .ok_or_else(|| OperonError::validation("interaction mapping not configured"))?;
```

The returned state and interaction IDs are the current values to submit.
Cloned Workstreams can retain source codes while receiving different generated
IDs, so refresh after administrative changes and fail clearly instead of using
a stale fallback. The interaction fetch returns the complete current catalog.

### Submit with known IDs

Use direct IDs when your integration already owns authoritative state and interaction IDs.

```rust,ignore
let known_state_id = "state-owned-by-my-application";
let known_interaction_id = "interaction-owned-by-my-application";

let request = TransactionRequest::new("case-123", known_interaction_id)?
    .with_state_id(known_state_id)
    .with_active_time_seconds(37)
    .with_payload_bytes(br#"{"caseId":"case-123"}"#);

let transaction = client.submit_transaction(request).await?;
println!("{}", transaction.id);
```

This submits the application-owned IDs directly. Direct-ID submission remains
supported and is not deprecated; the caller is responsible for keeping those
IDs aligned with the intended Workstream.

### Fetch and filter movement interactions

Use the interaction catalog to select movement-type interactions for distinct application behavior.

```rust,ignore
use operon_sdk::models::INTERACTION_TYPE_MOVEMENT;

let movements: Vec<_> = client
    .get_workstream_interactions(None)
    .await?
    .interactions
    .into_iter()
    .filter(|interaction| {
        interaction.r#type.as_deref() == Some(INTERACTION_TYPE_MOVEMENT)
    })
    .collect();
```

`movements` contains every fetched movement interaction for the selected
Workstream. Filtering is client-side and does not establish membership or
submission eligibility.

### Fetch Workstream participants

Use the participant catalog when you need to inspect configured participant IDs and DIDs.

```rust,ignore
let participants = client.get_workstream_participants(None).await?;
for participant in participants.participants {
    println!("{} {}", participant.id, participant.did);
}
```

Each returned item exposes its server-provided ID and DID for application
selection. Do not invent a participant identity or infer a DID without
resolving the returned catalog data.

### Generate and validate signatures

Use signature headers to authenticate the exact canonical payload bytes without submitting a transaction.

```rust,ignore
let payload = br#"{"caseId":"case-123"}"#;
let headers = client.generate_signature_headers(payload, None).await?;
let validation = client.validate_signature_headers(payload, &headers).await?;
println!("{}", validation.status);
```

Validation first compares the supplied payload hash with a locally computed
SHA-256 hash, then calls the remote Operon signature-verification endpoint with
the payload bytes and signature headers. The bytes must remain identical
because whitespace or serialization changes the hash; neither operation
submits a transaction.

### Validate a session and configure heartbeat

Use PAT session validation independently from heartbeat configuration for a long-lived client.

```rust,ignore
use std::time::Duration;

use operon_sdk::{validate_session, OperonClient, OperonConfig, SessionValidationConfig};

let session = validate_session(
    &SessionValidationConfig::default(),
    &std::env::var("OPERON_PAT")?,
)
.await?;
println!("{:?}", session.participant_did);

let heartbeat_config = OperonConfig::builder()
    .client_id(std::env::var("OPERON_CLIENT_ID")?)
    .client_secret(std::env::var("OPERON_CLIENT_SECRET")?)
    .session_heartbeat_interval(Duration::from_secs(30))
    .build()?;
let heartbeat_client = OperonClient::new(heartbeat_config)?;
let heartbeat_result = heartbeat_client.init().await;
heartbeat_client.close().await;
heartbeat_result?;
```

`validate_session` checks the supplied PAT once. A positive heartbeat interval
starts background upkeep during `init`; `close` stops that work even when
initialization returns an SDK error. Because `close` has no error return, the
original initialization result remains authoritative.

### Submit using PAT helpers

Use this standalone flow when a caller-owned PAT authenticates signing and submission without constructing an `OperonClient`.

```rust,ignore
use operon_sdk::models::{hash_bytes, TransactionRequest, ALGORITHM_EDDSA};
use operon_sdk::{
    fetch_workstream, fetch_workstream_interactions, fetch_workstream_participants,
    sign_hash_with_pat, submit_transaction_with_pat, ClientApiConfig, OperonError,
    WorkstreamDataConfig,
};

let pat = std::env::var("OPERON_PAT")?;
let data_config = WorkstreamDataConfig::default();

let workstream = fetch_workstream(&data_config, &pat, None).await?;
let state = workstream
    .find_state_by_source_code("READY_FOR_REVIEW")
    .ok_or_else(|| OperonError::validation("state mapping not configured"))?;

let catalog = fetch_workstream_interactions(&data_config, &pat, None).await?;
let interaction = catalog
    .find_interaction_by_source_code("CLAIM_REVIEWED")
    .ok_or_else(|| OperonError::validation("interaction mapping not configured"))?;

let participants = fetch_workstream_participants(&data_config, &pat, None).await?;
if participants.has_more {
    return Err(OperonError::validation(
        "participant catalog is incomplete; cannot resolve interaction target DID",
    )
    .into());
}
let target_participant_id = interaction
    .target_participant_id
    .as_deref()
    .map(str::trim)
    .filter(|id| !id.is_empty())
    .ok_or_else(|| {
        OperonError::validation("interaction target participant is not configured")
    })?;
let target_did = participants
    .participants
    .iter()
    .find(|participant| participant.id == target_participant_id)
    .map(|participant| participant.did.trim())
    .filter(|did| !did.is_empty())
    .ok_or_else(|| {
        OperonError::validation("interaction target participant DID is not configured")
    })?
    .to_string();

let payload = br#"{"caseId":"case-123"}"#;
let payload_hash = hash_bytes(payload);
let signature = sign_hash_with_pat(
    &ClientApiConfig::default(),
    &pat,
    &payload_hash,
    ALGORITHM_EDDSA,
)
.await?;

let request = TransactionRequest::new("case-123", interaction.id.clone())?
    .with_target_did(target_did)
    .with_state_id(state.id.clone())
    .with_state_label(state.name.clone())
    .with_active_time_seconds(37)
    .with_payload_bytes(payload)
    .with_signature(signature);

let transaction =
    submit_transaction_with_pat(&ClientApiConfig::default(), &pat, request).await?;
println!("{}", transaction.id);
```

The PAT supplies omitted Workstream context and source DID. A public
`WorkstreamInteraction` exposes `target_participant_id`, not `target_did`, so
the recipe refuses an incomplete participant catalog before participant lookup
and maps the target participant ID to a returned DID. It then signs and submits
the locally computed, unpadded base64url SHA-256 payload hash.

## Lookup and submission behavior

`find_state_by_source_code` and `find_interaction_by_source_code` trim the input
and configured catalog values, compare case-insensitively, and return the first
match. Lookup does not filter by status: active, inactive, archived, missing,
and future status values remain discoverable. Blank or unknown source codes
return `None`.

The interaction fetch returns the complete catalog at fetch time. `sourceCode`
is discovery metadata and is never a `TransactionRequest` or transaction JSON
field; only resolved platform state and interaction IDs are submitted.
Successful lookup does not bypass server-side Workstream membership, ownership,
or eligibility checks because the server remains authoritative.

Administrators can change or clear mappings, so refresh catalogs after those
changes and fail clearly instead of silently using a stale ID. Direct-ID
submission remains supported for application-owned authoritative IDs.

When payload bytes are supplied, the SDK computes their SHA-256 hash locally;
transaction submission sends only `payloadHash`, not the payload bytes.
Signature validation is a separate operation that sends those bytes to the
remote verification endpoint after its local hash check. Active time must be
non-negative.

## API summary

- `OperonConfig::builder`, `OperonClient::new`, `init`, `get_workstream`,
  `get_workstream_interactions`, `get_workstream_participants`,
  `submit_transaction`, and `close` are the primary client APIs.
- `find_state_by_source_code` and `find_interaction_by_source_code` resolve
  discovery metadata to platform IDs.
- `generate_signature_headers` and `validate_signature_headers` create and
  verify Operon signature headers over bytes.
- `validate_session` validates a PAT; `session_heartbeat_interval` configures
  managed heartbeat after client initialization.
- `fetch_workstream`, `fetch_workstream_interactions`,
  `fetch_workstream_participants`, `models::hash_bytes`, `sign_hash_with_pat`,
  and `submit_transaction_with_pat` support standalone caller-owned PAT flows.

## Development and packaging

Run the package checks from `rust/operon-sdk`:

```bash
cargo fmt --check
cargo test --locked
cargo clippy --locked -- -D warnings
cargo package --locked
```

The crate is released as `operon-sdk = "1.5.0"`. `cargo package` builds a local
package archive for inspection; it does not publish the crate.

Licensed under Apache-2.0.
