# Changelog

All notable SDK changes are documented in this file.

## Node.js, Python, Java, .NET, and Rust v2.0.0 - 2026-12-07

- Added a credential-scoped Workstream client. Open a case with one movement
  and optional tags. Report later movements, assignments, and decisions with
  optional tags and your own actor, queue, and assignee IDs and names.
- Reporting accepts an optional event ID. Receipts expose the supplied or
  generated source event ID and the platform Case ID when available.
- Added aggregate Workstream configuration, saved resources, case lists,
  lookups by platform or source case ID, and case history. Configuration
  includes System state mappings, and Participant responses retain `stateIds`.
- Workflow helpers, session validation, and the default heartbeat now use
  the V2 Client API. SDK errors retain the server's `request_id`. Case
  summaries distinguish an explicitly cleared resource from an omitted one.
- Decision reports support `childId`, including in case history. The SDK
  quickstarts use the same examples as the four-tab customer workbook.

## Go v2.0.0 optional event IDs - 2026-12-07

- `CreateCase`, `ReportMovement`, `ReportAssignment`, and `ReportDecision` now
  omit an empty `EventCorrelationID`. Supply your source event ID when available
  or read the ID Operon generated from `receipt.SourceEventID`.
- Install with `go get github.com/operon-cloud/operon-sdk/go/v2@go-sdk-v2.0.0-optional-event-id`.

## Go v2.0.0 workflow routing update - 2026-12-07

- Existing Go submission, configuration, receipt, case, and resource helpers
  now use the V2 workflow routes. Session validation and the default heartbeat
  also use V2.
- `client.Workstream()` now supports listing cases and resources, reading case
  history, and looking up a case by its Operon ID or the customer's correlation ID.
- Install with `go get github.com/operon-cloud/operon-sdk/go/v2@go-sdk-v2.0.0-workflow-routing`.
  The SDK reports `v2.0.0`. The original Go module tag retains its published checksum.

## Go v2.0.0 - 2026-12-07

- Install with `go get github.com/operon-cloud/operon-sdk/go/v2@v2.0.0`.
  Update Go imports to include the `/v2` suffix.
- Use `client.Workstream()` to read configuration and report movements,
  assignments, and decisions. Open a case with one movement and optional
  case tags. Later reports can add tags.
- Report source IDs and event-time names for actors, queues, and assignees,
  or select saved Operon resources. Receipts expose the platform Case ID
  when the server supplies it.
- Follow the Go reporting quickstart alongside the four-tab customer workbook.

## Go v1.5.0 - 2026-12-04

- Added `SubmitMovement`, `SubmitAssignment`, and `SubmitDecision` for
  Workstream Observations on the existing authenticated client.
- Added `GetObservationConfiguration` for capture settings and source
  vocabulary, and `GetObservationReceipt` for publication status.
- Exposed the server request ID through `APIError.RequestID` when the response
  includes `request_id`. Callers using positional `APIError` struct literals
  must supply the new field or use keyed literals.
- Observation methods require an Operon environment with the Client API
  Observation endpoints deployed.

## v1.5.0 - 2026-08-21

### All SDKs

- Enhanced the public `WorkstreamInteraction` model with the optional
  interaction `sourceCode` returned by Client API.
- Added response-level interaction source-code lookup helpers in Go, Node.js,
  Python, Java, .NET, and Rust. Lookup trims surrounding whitespace, compares
  case-insensitively, returns the first catalog match, and does not filter by
  interaction status.
- Documented the clone-safe fetch-resolve-submit pattern: cloned Workstreams
  preserve configured source codes while receiving new interaction IDs.
- Kept the transaction wire contract unchanged. SDK requests continue to send
  only the resolved `interactionId`; they do not add `sourceCode` or
  `interactionSourceCode`.
- Preserved the pre-v1.5.0 Java interaction constructor through an overload.
  Go callers using unkeyed `WorkstreamInteraction` literals and Rust callers
  using direct struct literals must add the new field; normal catalog
  deserialization remains additive.

## v1.4.2 - 2026-08-05

### All SDKs

- Added caller-injected token providers alongside complete client-credentials
  configuration, with strict rejection of mixed auth settings.
- Normalized provider tokens before use, including JWT metadata fallback,
  explicit-value precedence, replacement of prior token context, and rejection
  of blank bearer values.
- Standardized transaction submission on one token selected after interaction
  enrichment and reused for managed signing and transaction creation. Managed
  signing now requires the current operation token to contain a participant DID.
- Kept transaction payloads hash-only: SDKs compute SHA-256 locally and submit
  only the resulting hash.
- Added complete Workstream state catalog fields and helpers for ID, name,
  upstream `sourceCode`, default state, and active states. Transactions continue
  to carry resolved `stateId` values rather than Workstream source codes.
- Added `activeTimeSeconds` / `active_time_seconds` transaction support with
  client-side rejection of negative values, including direct-PAT submission.
- Added the `movement` interaction type constant across catalog consumers.
- Preserved structured API error details and corrected optional-field omission,
  token-expiration fallback, token-scope catalog invalidation, provider rotation,
  heartbeat refresh, timeout coverage, immediate first heartbeat behavior, and
  malformed-URL handling where applicable to each runtime.

### .NET SDK

- Removed the .NET-only movement route projection fields `FromStateId`,
  `FromStateLabel`, `ToStateId`, and `ToStateLabel`. Movement remains an
  interaction type; route endpoints are not part of the shared SDK contract.

## v1.4.1 - 2026-07-02

### Go SDK

- Exposed full Workstream state catalog fields returned by client-api:
  - `states[].sourceCode`
  - `states[].slaClockStart`
  - `states[].slaClockStop`
- Added Workstream state lookup helpers:
  - `FindState`
  - `FindStateByName`
  - `FindStateBySourceCode`
  - `DefaultState`
  - `ActiveStates`
- Kept transaction submission state behavior server-authoritative: the SDK does not submit `sourceCode` or synthesize state defaults.

## v1.4.0 - 2026-07-02

### Go SDK

- Added injectable auth through `TokenProvider`, `Token`, and `Config.TokenProvider` so server-side integrations can supply scoped short-lived PATs instead of configuring SDK-owned client credentials.
- Added token claim propagation for participant, workstream, workspace, customer, identity, tenant, role, session, and org metadata, with JWT claim fallback when providers only return an access token.
- Kept transaction submission hash-only: the Go SDK continues to submit `payloadHash` and does not send `payloadData`.
- Kept one provider token per `SubmitTransaction` operation, including managed self-signing and transaction creation.
- Added optional injected-provider `ForceRefresh(ctx)` support for heartbeat-driven refresh without adding it to the public `TokenProvider` interface.
- Added `activeTimeSeconds` transaction request/response support and client-side validation that active time cannot be negative.
- Added `movement` interaction type support for Go catalog/type consumers.
- Improved managed self-signing failures when the access token does not include a participant DID.

## v1.3.0 - 2026-02-09

### Go SDK

- Added end-to-end actor and assignee attribution tracking for transactions.
  - `TransactionRequest` now supports:
    - `actorExternalId`, `actorExternalDisplayName`, `actorExternalSource`
    - `assigneeExternalId`, `assigneeExternalDisplayName`, `assigneeExternalSource`
  - `Transaction` response model now exposes the same actor/assignee fields.
- Added legacy ROI compatibility fields to request/response handling:
  - `roiBaseCost`, `roiBaseTime`, `roiCostSaving`, `roiTimeSaving`
- Updated transaction submission payload serialization so all optional context fields are sent when provided:
  - actor/assignee metadata
  - legacy ROI compatibility fields
  - `customerId`, `workspaceId`, `createdBy`
- Added client-side validation:
  - actor source is required when actor id/display name is supplied
  - assignee source is required when assignee id/display name is supplied
  - legacy ROI values cannot be negative
- Refreshed Go documentation samples to align with current API behavior and fields.

### Python SDK

- Upgraded Python SDK to functional parity with Go `v1.3.0`.
- Added full transaction parity fields and validation:
  - actor/assignee attribution (`actorExternal*`, `assigneeExternal*`)
  - ROI compatibility fields (`roiBaseCost`, `roiBaseTime`, `roiCostSaving`, `roiTimeSaving`)
  - workstream/state/context fields (`state`, `stateId`, `stateLabel`, `customerId`, `workspaceId`, `createdBy`)
- Migrated transaction enrichment/caching flows to workstream-era APIs:
  - reference data now loads from `/v1/interactions` and `/v1/participants`
  - workstream APIs use `/v1/workstreams/{workstreamId}/...`
- Added signature utilities and headers parity:
  - `generate_signature_headers`, `validate_signature_headers`
  - PAT variants for signing and validation
- Added PAT helper parity:
  - `sign_hash_with_pat`, `submit_transaction_with_pat`
  - `fetch_workstream`, `fetch_workstream_interactions`, `fetch_workstream_participants`
- Added `validate_session` helper parity for PAT session validation flows.
- Updated Python docs and examples to reflect the current API surface.

### Java SDK

- Upgraded Java SDK to functional parity with Go `v1.3.0`.
- Migrated SDK terminology and endpoints to workstream-era APIs while preserving channel compatibility aliases:
  - reference catalogue now loads from `/v1/interactions` and `/v1/participants`
  - workstream APIs now support `/v1/workstreams/{workstreamId}/...`
- Expanded transaction request/response models with parity fields:
  - actor/assignee attribution (`actorExternal*`, `assigneeExternal*`)
  - state fields (`state`, `stateId`, `stateLabel`)
  - ROI compatibility fields (`roiBaseCost`, `roiBaseTime`, `roiCostSaving`, `roiTimeSaving`)
  - context fields (`customerId`, `workspaceId`, `createdBy`)
- Added client-side validation parity:
  - actor source required when actor id/display is provided
  - assignee source required when assignee id/display is provided
  - legacy ROI values cannot be negative
- Added client workstream and signature parity methods:
  - `getWorkstream`, `getWorkstreamInteractions`, `getWorkstreamParticipants`
  - `generateSignatureHeaders`, `validateSignatureHeaders`
- Added PAT/session parity helpers:
  - `PatHelpers.signHashWithPAT`, `submitTransactionWithPAT`, `validateSignatureWithPAT`
  - `PatHelpers.fetchWorkstream*` helpers
  - `SessionValidator.validateSession`
- Refreshed Java documentation and examples to match the current API behavior.

### Node.js SDK

- Upgraded Node SDK to functional parity with Go `v1.3.0`.
- Migrated transaction/catalog flows to workstream-era APIs while preserving channel aliases:
  - reference data now loads from `/v1/interactions` and `/v1/participants`
  - workstream APIs now support `/v1/workstreams/{workstreamId}/...`
  - `channelId` remains supported as a compatibility alias for `workstreamId`
- Expanded transaction request/response models with parity fields:
  - actor/assignee attribution (`actorExternal*`, `assigneeExternal*`)
  - state fields (`state`, `stateId`, `stateLabel`)
  - ROI compatibility fields (`roiBaseCost`, `roiBaseTime`, `roiCostSaving`, `roiTimeSaving`)
  - context fields (`customerId`, `workspaceId`, `createdBy`)
- Added client-side validation parity:
  - actor source required when actor id/display is provided
  - assignee source required when assignee id/display is provided
  - legacy ROI values cannot be negative
- Added client workstream/signature parity methods:
  - `getWorkstream`, `getWorkstreamInteractions`, `getWorkstreamParticipants`
  - `generateSignatureHeaders`, `validateSignatureHeaders`
- Added PAT/session parity helpers:
  - `signHashWithPAT`, `submitTransactionWithPAT`, `validateSignatureWithPAT`
  - `fetchWorkstream`, `fetchWorkstreamInteractions`, `fetchWorkstreamParticipants`
  - `validateSession`
- Added Node tests for parity surfaces and updated existing suites for workstream-first semantics.

### .NET SDK

- Upgraded .NET SDK to functional parity with Go `v1.3.0`.
- Migrated transaction/catalog flows to workstream-era APIs while preserving channel aliases:
  - reference data now loads from `/v1/interactions` and `/v1/participants`
  - workstream APIs now support `/v1/workstreams/{workstreamId}/...`
  - `ChannelId` remains supported as a compatibility alias for `WorkstreamId`
- Expanded transaction request/response models with parity fields:
  - actor/assignee attribution (`actorExternal*`, `assigneeExternal*`)
  - state fields (`state`, `stateId`, `stateLabel`)
  - ROI compatibility fields (`roiBaseCost`, `roiBaseTime`, `roiCostSaving`, `roiTimeSaving`)
  - context fields (`customerId`, `workspaceId`, `createdBy`)
- Added client-side validation parity:
  - actor source required when actor id/display is provided
  - assignee source required when assignee id/display is provided
  - legacy ROI values cannot be negative
- Added client workstream/signature parity methods:
  - `GetWorkstreamAsync`, `GetWorkstreamInteractionsAsync`, `GetWorkstreamParticipantsAsync`
  - `GenerateSignatureHeaders*`, `ValidateSignatureHeaders*`
- Added PAT/session parity helpers:
  - `PatHelpers.SignHashWithPatAsync`, `SubmitTransactionWithPatAsync`, `ValidateSignatureWithPatAsync`
  - `PatHelpers.FetchWorkstream*` helpers and base64 payload decoder
  - `SessionValidator.ValidateSessionAsync`
- Updated .NET package version to `1.3.0` and refreshed docs/tests for the new API surface.

### Rust SDK

- Upgraded Rust SDK to functional parity with Go `v1.3.0`.
- Migrated transaction/catalog flows to workstream-era APIs while preserving channel compatibility aliases:
  - reference data now loads from `/v1/interactions` and `/v1/participants`
  - workstream APIs now support `/v1/workstreams/{workstreamId}/...`
  - `channelId` remains supported as a compatibility alias for `workstreamId`
- Expanded transaction request/response models with parity fields:
  - actor/assignee attribution (`actorExternal*`, `assigneeExternal*`)
  - state fields (`state`, `stateId`, `stateLabel`)
  - ROI compatibility fields (`roiBaseCost`, `roiBaseTime`, `roiCostSaving`, `roiTimeSaving`)
  - context fields (`customerId`, `workspaceId`, `createdBy`)
- Added client-side validation parity:
  - actor source required when actor id/display is provided
  - assignee source required when assignee id/display is provided
  - legacy ROI values cannot be negative
- Added client workstream/signature parity methods:
  - `get_workstream`, `get_workstream_interactions`, `get_workstream_participants`
  - `generate_signature_headers*`, `validate_signature_headers*`
- Added PAT/session parity helpers:
  - `sign_hash_with_pat`, `submit_transaction_with_pat`, `validate_signature_with_pat*`
  - `fetch_workstream*` helpers and base64 payload decoder
  - `validate_session`
- Updated Rust crate version to `1.3.0` and refreshed Rust docs/tests for the expanded API surface.
