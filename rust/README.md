# Operon Rust SDK

Rust 1.75+ client for Operon transaction, Workstream, and signature APIs.

## Installation

Add the SDK and Tokio for the runnable quickstart:

```toml
[dependencies]
operon-sdk = "1.5.0"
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
block preserves any SDK error until after `close().await` completes cleanup.
Rust `close` returns `()`, so there is no separate cleanup error to overwrite
the operation result.

## Authentication

External integrations use Operon-issued client credentials. The SDK exchanges
them for short-lived access tokens and manages renewal. Store credentials in a
server-side secret manager; never embed them in browser or mobile code.

## Cookbook

These recipes assume an initialized `client`.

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
