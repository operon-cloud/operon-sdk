# Operon SDK Cross-Language Parity Design

Date: 2026-08-05
Status: Approved
Target release: 1.4.2

## Owning Repository

This design governs the SDKs in:

```text
/Users/pavelgrebenshikov/Projects/trustoperon/operon-sdk
```

The implementation, package metadata, documentation, release commit, and tags
belong in this repository. Platform changes are already deployed and are not
part of this work.

## Source Inputs

This design consolidates and extends the earlier platform-authored SDK inputs:

- `operon-platform/docs/superpowers/specs/2026-07-01-operon-sdk-injectable-auth-design.md`
- `operon-platform/docs/superpowers/specs/2026-07-02-operon-sdk-workstream-state-catalog-design.md`

The current Go SDK at `go/v1.4.1` is the behavioral starting point. The target
is not a mechanical translation of Go syntax. It is a common observable
contract implemented with each language's normal conventions and corrected
where the audit found defects or inconsistencies.

## Problem

Go `v1.4.1` contains capabilities that the Node.js, Python, Java, .NET, and Rust
SDK releases do not expose consistently:

- caller-injected short-lived token providers;
- token claim normalization and JWT metadata fallback;
- one-token managed signing and transaction submission;
- complete Workstream state catalogs and lookup helpers;
- current active-time and movement behavior.

The non-Go package metadata and tags remain at `1.3.0`. Their implementations
also differ in token refresh, timeout, serialization, catalog reload, and error
behavior. Publishing only model additions would leave integrations behaving
differently by language.

## Goal

Release Go, Node.js, Python, Java, .NET, and Rust SDKs as `1.4.2` with functional
parity for authentication, transaction submission, Workstream state catalogs,
active time, movement interactions, and the bounded runtime corrections in this
document.

Parity means the same inputs produce the same relevant HTTP requests, metadata
resolution, validation failures, and helper results. Public APIs may use
language-native names and types.

## Success Criteria

The work is complete when:

1. All six SDKs implement the normative behavior in this document.
2. Native tests cover the shared behavioral matrix and language-specific
   corrections.
3. Every SDK's full test, build, lint, and package checks pass.
4. Package metadata, install examples, READMEs, and the changelog consistently
   identify `1.4.2`.
5. The root release tag and all language-specific `1.4.2` tags point to the same
   verified release commit.
6. Each package registry, plus the Go module proxy, resolves the published
   `1.4.2` artifact before the release is considered externally complete.

## Non-Goals

- Do not add RAED-specific types, endpoints, or identity-broker behavior.
- Do not add transaction `sourceResourceType` or `sourceResourceId` fields.
- Do not send raw `payloadData` to client-api.
- Do not put `sourceCode` on transaction requests.
- Do not move or replace the existing `go/v1.4.1` tag.
- Do not bring Go's standalone `dids` and JWS utility package to other
  languages.
- Do not introduce code generation or a shared cross-language runtime.
- Do not standardize unrelated initialization retries, HTTP-client ownership,
  disposal, or request mutation behavior.
- Do not preserve an older public shape solely for backward compatibility.
  Source-breaking corrections are acceptable in `1.4.2`.

## Considered Approaches

### 1. Contract-first, language-native implementation

Define the observable behavior once, implement it idiomatically in each SDK,
and verify it with a shared behavioral matrix plus native tests.

This is the selected approach. It makes Go the behavioral master without
forcing Go-specific abstractions into other languages.

### 2. Mechanical Go port

Translate Go's types and control flow directly into each language. This is
simple to compare line by line, but it produces awkward APIs and can reproduce
known Go defects.

### 3. Generated shared contracts

Generate public models or clients from a common schema. This could reduce future
drift, but it introduces a new toolchain and migration larger than the parity
release requires.

## Compatibility Policy

`1.4.2` is a coordinated contract release. Backward compatibility with
language-specific `1.3.0` auth abstractions or fields is not a requirement.

Existing behavior that is part of the approved common contract remains, such
as client-credentials auth, PAT helpers, channel compatibility aliases already
shared by the SDKs, transaction attribution fields, and session validation.
Compatibility wrappers should not be added merely to preserve a divergent API.

## Canonical Authentication Contract

### Authentication modes

Every SDK supports exactly two client authentication modes:

1. **Client credentials:** SDK-owned token acquisition using client ID, client
   secret, token URL, scope, and audience.
2. **Injected provider:** caller-owned acquisition using a token provider.

The injected provider's only required operation is conceptually:

```text
Token(cancellation) -> Token or error
```

Each language should use its native async/cancellation model. The provider may
cache and refresh internally. The SDK must not assume where the token came
from.

Configuration validation occurs before network activity:

- provider mode requires a provider;
- client-credentials mode requires client ID and client secret and applies the
  existing default token URL when no token URL is supplied;
- no-auth configuration is invalid;
- provider mode combined with any client-credential-only setting is invalid;
- client-credential-only settings are client ID, client secret, token URL,
  scope, and audience;
- defaults for client-credential-only settings must be applied only after the
  mode is selected, so a default token URL does not make provider mode mixed.

### Public token shape

Each language exposes an equivalent of:

| Field | Requirement |
| --- | --- |
| access token | Required, nonblank string |
| expiration | Optional absolute timestamp |
| participant DID | Optional string |
| participant ID | Optional string |
| participant name | Optional string |
| workstream ID | Optional string |
| workspace ID | Optional string |
| customer ID | Optional string |
| email | Optional string |
| name | Optional string |
| tenant IDs | Optional collection of strings |
| roles | Optional collection of strings |
| member ID | Optional string |
| session ID | Optional string |
| org ID | Optional string |

Names and date types should follow local conventions while serializable meaning
stays the same.

### Token normalization

Every token returned by an injected provider is normalized before use:

1. Trim the access token and reject it if blank.
2. Decode the JWT payload without signature verification for metadata fallback
   only. The API remains responsible for authenticating the bearer token.
3. Read these claims when present: `participant_did`, `participant_id`,
   `participant_name`, `workstream_id`, legacy `channel_id`, `workspace_id`,
   `customer_id`, `email`, `name`, `tenant_ids`, `roles`, `member_id`,
   `session_id`, `org_id`, and `exp`.
4. Prefer `workstream_id` over legacy `channel_id`.
5. An explicit nonblank provider scalar overrides the decoded JWT scalar.
6. An explicitly supplied collection, including an empty collection, overrides
   JWT metadata. An absent or null collection falls back to the JWT claim.
7. Trim collection entries and omit blank entries while preserving order.
8. An explicit expiration overrides `exp`; otherwise convert `exp` to the
   language's UTC timestamp representation.
9. A malformed or opaque access token is still usable as a bearer token. JWT
   fallback simply yields no metadata.

The normalized metadata associated with a newly selected token replaces prior
token metadata. Missing fields must not silently retain a previous principal's
identity. In particular, the managed-signing DID check uses the selected
operation token, not a stale client-level cache.

### Optional force refresh

Provider implementers are required to supply only normal token acquisition.
Force refresh is an optional capability, represented through capability
detection, a secondary interface/protocol, or a default method as appropriate
for the language.

Heartbeat behavior is:

1. Send a heartbeat immediately when heartbeat processing starts.
2. Use normal token acquisition for the heartbeat.
3. On HTTP 401, invoke optional force refresh when available; otherwise invoke
   normal token acquisition as the fallback.
4. Do not immediately retry that failed heartbeat. The refreshed token is for
   subsequent work.
5. Preserve existing behavior for non-401 failures.

The SDK does not add force refresh between signing and transaction creation.

## Transaction Submission Contract

### Operation token boundary

`SubmitTransaction` may initialize the client and load catalogs before the
transaction operation. Those preparatory requests may independently acquire
tokens.

After enrichment is complete, the SDK selects one operation bearer token. That
same bearer is used for both managed signing and transaction creation. The SDK
must not call the provider again between those two requests.

This keeps signing and creation under one authenticated principal. A 401 from
either call is surfaced to the caller. The SDK does not automatically retry the
transaction or switch principals mid-operation.

### Payload and signing flow

The managed flow is:

1. Ensure initialization and resolve interaction metadata.
2. Resolve or compute the deterministic payload hash locally.
3. Select and normalize the operation token.
4. If managed self-signing is needed, require a participant DID on that token
   before any signing request.
5. Call the signing endpoint with the operation bearer and payload hash.
6. Build the transaction request using the signature and the same payload hash.
7. Submit the transaction with the same operation bearer.

The transaction wire payload contains `payloadHash`; it never contains raw
`payloadData`. SDKs may accept raw bytes or a language-native payload value
locally for hashing.

When the caller provides a signature, the SDK does not make a managed signing
request. Existing signature and transaction validation still apply.

### State authority

Transactions may forward caller-supplied `state`, `stateId`, and `stateLabel`.
The SDK must not:

- look up a transaction state automatically;
- synthesize the Workstream default state;
- add `sourceCode` or a source-code equivalent to the transaction request;
- canonicalize a label from a state ID.

Client-api remains authoritative for state validation, canonical labels, and
default-state selection.

### Optional field serialization

Absent optional transaction fields are omitted from JSON instead of being
serialized as empty strings, nulls, empty collections, or language-default
numeric values.

This rule specifically removes Python's default empty state and zero-value ROI
fields from requests. `activeTimeSeconds` remains nullable/optional so an
explicit value of `0` is distinguishable from omission and must be serialized.
Negative active time remains a client-side validation error.

### PAT helpers

Direct-PAT helpers remain available and follow the same hash-only, optional
field, active-time, state-authority, and error-decoding contract. They do not
participate in injected-provider acquisition because the caller supplies the
bearer directly.

Go's `SubmitTransactionWithPAT` must forward `activeTimeSeconds`; its current
omission is a defect.

## Workstream State Catalog Contract

Every SDK exposes these Workstream fields:

```text
states: WorkstreamState[]
defaultStateId: string?
```

Every `WorkstreamState` exposes:

```text
id: string
name: string
status: string
sourceCode: string?
slaClockStart: boolean
slaClockStop: boolean
```

Both authenticated client retrieval and direct-PAT retrieval must retain all
of these fields from client-api.

### Helper semantics

Every SDK provides language-native equivalents of:

- find state by ID;
- find state by name;
- find state by source code;
- get the configured default state;
- get active states.

The required behavior is:

- trim lookup input;
- compare case-insensitively;
- return the first matching state in API order;
- return the language-native no-result value for blank input or no match;
- resolve the default only through `defaultStateId` and do not invent one;
- treat trimmed, case-insensitive `active` as active;
- preserve API order when filtering active states;
- return an active-state collection that does not expose mutable internal cache
  storage.

Recommended API placement is:

| SDK | Placement |
| --- | --- |
| Go | Existing `Workstream` methods |
| Node.js | Exported pure helper functions |
| Python | `Workstream` model methods |
| Java | `Workstream` record/class methods |
| .NET | `Workstream` model methods |
| Rust | `impl Workstream` methods |

These helpers are local and pure. They perform no network calls and do not
mutate transaction requests.

## Active Time and Movement

All SDKs expose `activeTimeSeconds` on transaction requests and responses using
language-native nullable integer types. Submission validates that a supplied
value is nonnegative. Client and PAT submission paths both forward it.

All SDKs expose the `movement` interaction type constant and retain the common
interaction catalog fields returned by client-api.

The common backend contract does not include movement route projection fields.
Remove .NET-only `FromStateId`, `FromStateLabel`, `ToStateId`, and
`ToStateLabel` from `InteractionSummary` and `WorkstreamInteraction`. Correct
the unreleased changelog entry that currently claims movement route fields are
exposed by all SDKs.

## Bounded Runtime Corrections

The parity release includes only these additional corrections:

### Go

- Forward `activeTimeSeconds` from `SubmitTransactionWithPAT`.
- Enforce the approved provider-only mixed-auth rules, including token URL,
  scope, and audience.
- Ensure the missing-DID guard evaluates the current operation token.
- Correct the stale movement-route changelog statement.

### Node.js

- Add the shared injectable-auth, token normalization, operation-token,
  missing-DID, state-catalog, and conformance behavior.
- No unrelated runtime refactor is required.

### Python

- Make provider-only configuration valid without client credentials.
- Add JWT claim and expiration fallback.
- Make force refresh optional with normal acquisition as fallback.
- Omit absent state, ROI, and other optional transaction fields from JSON.
- Add the shared operation-token, missing-DID, and state-catalog behavior.

### Java

- Permit construction with a caller-supplied provider.
- Apply the configured request timeout to every outbound HTTP request, not only
  connection establishment.
- Add the shared token normalization, operation-token, missing-DID, and
  state-catalog behavior.

### .NET

- Permit provider-only configuration without client credentials.
- Make force refresh optional rather than mandatory for provider implementers.
- Add JWT claim and expiration fallback.
- Remove the permanent client-level cache of the first provider token. Ask the
  provider at operation boundaries and let the provider own caching.
- Remove the non-contract movement route fields identified above.
- Add the shared operation-token, missing-DID, and state-catalog behavior.

### Rust

- Add injectable-provider configuration and token normalization.
- Add the shared operation-token, missing-DID, and state-catalog behavior.
- Make a catalog lookup miss perform a real forced reference-data reload.
- Return a configuration error for an invalid URL instead of panicking.
- Send the first configured heartbeat immediately.

## Error, Timeout, and Cancellation Behavior

- Provider errors are surfaced without being converted into successful empty
  tokens.
- Blank provider access tokens fail before any authenticated API request.
- Missing participant DID for managed signing fails before the signing request.
- API errors retain enough HTTP status and server code/detail information for
  callers to classify authentication, authorization, validation, and retryable
  failures.
- Invalid configuration, including URLs, returns an error from validation or
  construction rather than panicking.
- All outbound calls honor the SDK's configured timeout and the language's
  existing cancellation mechanism.
- This release adds no general automatic transaction retry policy.

## Behavioral Conformance Matrix

The implementation will maintain one written matrix of required scenarios and
exercise it through native tests in each SDK. Shared JSON fixtures may be used
where they reduce drift, but there will be no generated client or shared test
runtime.

### Authentication scenarios

- provider-only configuration succeeds;
- complete client credentials succeed;
- no-auth and mixed-auth configurations fail before network activity;
- blank access token fails;
- explicit scalar metadata overrides JWT metadata;
- absent scalar metadata falls back to JWT metadata;
- explicit empty roles/tenant IDs override JWT collections;
- absent roles/tenant IDs fall back to JWT collections;
- explicit expiration overrides `exp`, and missing expiration falls back;
- opaque non-JWT access tokens remain valid bearers;
- optional refresh is used on heartbeat 401 and normal acquisition is the
  fallback;
- heartbeat starts immediately.

### Transaction scenarios

- one operation token is used for both managed sign and submit;
- no provider call occurs between sign and submit;
- missing current-token participant DID prevents the signing request;
- manual signatures bypass managed signing;
- raw payload input produces a deterministic hash;
- request JSON contains `payloadHash` and excludes `payloadData`;
- absent optional fields are omitted;
- explicit `activeTimeSeconds = 0` is included;
- negative active time is rejected;
- caller-supplied state fields are forwarded without `sourceCode` or SDK
  defaulting;
- PAT submission forwards active time and follows the same wire contract;
- HTTP errors retain status and server details.

### State catalog scenarios

- client and PAT retrieval decode all state fields and `defaultStateId`;
- ID, name, and source-code helpers trim and compare case-insensitively;
- duplicate matches return the first API-order item;
- blank and missing lookups return no result;
- default-state lookup returns only the configured matching state;
- active filtering is normalized, ordered, and defensively returned.

### Runtime correction scenarios

- Java request timeout applies after connection establishment;
- .NET observes provider token rotation across operation boundaries;
- .NET interaction models exclude removed route fields;
- Python omits language-default optional values;
- Rust reload-on-miss performs a second catalog fetch;
- Rust invalid URLs return errors;
- Rust heartbeat sends before the first interval elapses.

## Implementation Boundaries

Implementation should proceed test-first in bounded language slices:

1. Correct Go and establish the final `1.4.2` behavioral baseline.
2. Implement auth and state parity independently in Node.js and Python.
3. Implement auth and state parity independently in Java and .NET.
4. Implement auth and state parity in Rust.
5. Integrate documentation, metadata, package checks, and the full repository
   verification matrix.

Work may be parallelized by language because each SDK owns separate source and
test trees. Shared root documentation and release metadata should be integrated
only after the language slices are reviewed.

## Versioning and Release

All package versions move directly to `1.4.2`. Do not publish the non-Go SDKs as
`1.4.0` or `1.4.1`, and do not alter `go/v1.4.1`.

Update at least these version sources and their generated lock metadata where
applicable:

- Go runtime version source and tests;
- Node.js `package.json` and lockfile;
- Python `pyproject.toml`;
- Java `pom.xml`;
- .NET project package version;
- Rust `Cargo.toml` and lockfile;
- root and language READMEs, install commands, and changelog.

After all verification passes, create one release commit. These tags must all
point to that exact commit:

```text
v1.4.2
go/v1.4.2
node/v1.4.2
python/v1.4.2
java/v1.4.2
dotnet/v1.4.2
rust/v1.4.2
```

Publishing targets are the existing package identities:

- Go module proxy: `github.com/operon-cloud/operon-sdk/go@v1.4.2`
- npm: `@operoncloud/operon-sdk@1.4.2`
- PyPI: `operon-sdk==1.4.2`
- Maven: `cloud.operon:operon-sdk:1.4.2`
- NuGet: `Operon.Sdk` version `1.4.2`
- crates.io: `operon-sdk` version `1.4.2`

The 2026-08-05 registry audit found only the Go module publicly resolvable. The
configured npm, PyPI, Maven Central, and NuGet identities returned not found,
and the anonymous crates.io API did not permit confirmation. Therefore `1.4.2`
is treated as the first public non-Go registry release. Registry organization,
namespace, signing, and publisher credentials are an external release-readiness
gate. All lanes must be confirmed before tags are created; missing access does
not justify moving a tag or publishing only a subset under the coordinated
version.

Package artifacts must be built and inspected before publication. After
publication, resolve each exact version from its registry. A source tag without
a consumable registry artifact is not a complete non-Go release.

## Documentation Requirements

Each language README must include:

- the `1.4.2` install command;
- one client-credentials example;
- one injected-provider example;
- the provider's ownership of token caching and refresh;
- the one-token sign-and-submit guarantee;
- hash-only transaction behavior;
- a Workstream state lookup example;
- active-time and movement support where those APIs are documented.

The root README must report every SDK at `1.4.2`. The changelog must describe
the common contract, list the bounded language corrections, and remove the
incorrect movement-route claim.

## Final Acceptance Gate

No `1.4.2` tag or package publication occurs until:

- every shared conformance scenario passes in every applicable SDK;
- every language's complete existing suite remains green;
- formatting, linting, compilation, and package dry runs pass;
- release metadata and docs contain no stale `1.3.0`, `1.4.0`, or `1.4.1`
  consumer instructions except historical changelog entries;
- the final diff contains no raw `payloadData`, transaction `sourceCode`, or
  transaction source-resource additions;
- all tags are verified against the final release commit.

There are no unresolved design questions. Exact file-level tasks and commands
belong in the implementation plan after written-spec approval.
