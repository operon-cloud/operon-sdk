# Interaction Source Code SDK Functional Scope

Date: 2026-08-20
Reviewed: 2026-08-21
Status: Approved functional scope
Phase: 2 - SDK
Release: 1.5.0

## Owning Repository

This specification governs future SDK work in:

```text
/Users/pavelgrebenshikov/Projects/trustoperon/operon-sdk
```

It is intentionally self-contained so the SDK owner can implement and release
the feature without reconstructing decisions from the platform workstream.

This document is a functional specification, not an implementation plan. The
Phase 1 platform task must not modify SDK source code, tests, package metadata,
or release artifacts and must not create an SDK implementation plan.

## Platform Dependency

Phase 1 is complete. The platform interaction catalog exposes this optional
property:

```json
{
  "id": "intr-platform-generated-id",
  "sourceCode": "CLAIM_RECEIVED"
}
```

The catalog endpoint remains:

```text
GET /client-api/v1/workstreams/{workstreamId}/interactions
```

The Client API aggregates all underlying data-service pages before returning a
successful response. The returned response therefore contains the complete
Workstream interaction catalog at fetch time and reports `hasMore: false`.

The platform guarantees that configured non-empty source codes are trimmed and
case-insensitively unique within a Workstream under normal authoritative write
validation. The same code may exist in another Workstream. Existing records may
omit the field.

Transaction submission remains interaction-ID-only.

## Problem

Interaction IDs are platform-generated and change when a Workstream is cloned.
Customers need a stable, customer-controlled lookup key so the same integration
configuration can resolve the corresponding interaction in the original and
cloned Workstreams.

SDKs already provide an analogous convenience lookup for Workstream state
`sourceCode`. Interaction catalogs need the same resolution capability without
changing the transaction wire contract.

## Goal

Across Go, Node.js, Python, Java, .NET, and Rust:

1. Decode the optional interaction `sourceCode` returned by Client API.
2. Expose it through each language's public `WorkstreamInteraction` model.
3. Provide a language-native helper that resolves a source code within a
   previously fetched `WorkstreamInteractionsResponse`.
4. Document the fetch-resolve-submit integration pattern.
5. Preserve direct interaction-ID submission as a fully supported option.

## Non-Goals

- Do not add `sourceCode`, `interactionSourceCode`, or an equivalent property to
  any transaction request.
- Do not change Client API or any platform repository.
- Do not make transaction submission fetch an interaction catalog.
- Do not make the lookup helper perform network calls, caching, retries, or
  transaction submission.
- Do not filter helper results by interaction status.
- Do not derive a source code from an interaction name.
- Do not add a client-side uniqueness validator; the platform owns writes and
  uniqueness.
- Do not change state-source-code behavior.
- Do not introduce a cross-language generated model or shared runtime.
- Do not implement or release only one language as the completed Phase 2
  feature.

## Normative Model Contract

The JSON property is exactly `sourceCode`. It is optional. Each SDK must decode
the property without changing the existing interaction catalog endpoint or
response wrapper.

Required public model additions are:

| SDK | Public model field |
| --- | --- |
| Go | `SourceCode string` with `json:"sourceCode,omitempty"` |
| Node.js | `sourceCode?: string` |
| Python | `source_code: str` with Pydantic alias `sourceCode` and the SDK's existing empty-string default convention |
| Java | nullable `String sourceCode` record component |
| .NET | nullable `string? SourceCode` property |
| Rust | `source_code: Option<String>` with serde rename `sourceCode` |

The Java record must retain an overload with the pre-v1.5.0 constructor
signature that delegates to the expanded record constructor with a null source
code. This preserves existing constructor calls while exposing the new record
component.

The field belongs to `WorkstreamInteraction`, not `InteractionSummary`, unless
a future server contract independently adds it to another payload. Missing
values must decode using each SDK's established optional-field convention and
must not fail catalog decoding.

Legacy Workstream/channel aliases continue to behave as they do today.

## Normative Lookup API

The helper operates on an already fetched interaction response because the
interaction catalog is returned separately from the Workstream state catalog.

The required public API shape is:

| SDK | Public lookup API |
| --- | --- |
| Go | `func (r *WorkstreamInteractionsResponse) FindInteractionBySourceCode(sourceCode string) *WorkstreamInteraction` |
| Node.js | `findWorkstreamInteractionBySourceCode(response: WorkstreamInteractionsResponse \| undefined, sourceCode: string): WorkstreamInteraction \| undefined` exported from the package root |
| Python | `WorkstreamInteractionsResponse.find_interaction_by_source_code(source_code: str) -> Optional[WorkstreamInteraction]` |
| Java | `WorkstreamInteractionsResponse.findInteractionBySourceCode(String sourceCode) -> Optional<WorkstreamInteraction>` |
| .NET | `WorkstreamInteractionsResponse.FindInteractionBySourceCode(string? sourceCode) -> WorkstreamInteraction?` |
| Rust | `WorkstreamInteractionsResponse::find_interaction_by_source_code(&self, source_code: &str) -> Option<&WorkstreamInteraction>` |

Language implementations may use private normalization helpers, but the public
names and return semantics above are part of this functional contract. The
helper should live beside the response/model helpers according to each SDK's
current organization.

## Lookup Semantics

All six SDKs must produce the same observable result:

1. Trim surrounding whitespace from the lookup input.
2. Return no match when the input is empty or whitespace-only.
3. Compare the normalized input to configured interaction source codes
   case-insensitively, using the same language-native normalization convention
   already used by that SDK's state-source-code helper.
4. Defensively trim the model value during comparison even though the platform
   stores normalized values.
5. Ignore interactions whose source code is absent, empty, or whitespace-only.
6. Return the first matching interaction in catalog order.
7. Return the configured match regardless of whether its status is active,
   inactive, archived, missing, or an unknown future value.
8. Return no match for an absent/null response where the language permits one,
   an empty catalog, or an unknown source code.
9. Do not mutate the response, interaction, transaction request, or client
   configuration.
10. Do not perform a network request.
11. Search only `response.interactions`.

The helper is non-throwing. Blank input, an empty catalog, an absent configured
value, or an unknown source code produces the language-native no-match value.
Existing catalog-fetch and transaction-submission errors remain unchanged.

The platform is expected to prevent normal duplicate configuration. Defining
first-match behavior keeps the helper deterministic if legacy or externally
written data contains duplicates.

For a response returned by the current Client API endpoint, no match means that
the source code was absent from the complete Workstream interaction catalog at
fetch time.

### Behavior matrix

| Catalog value | Lookup input | Result |
| --- | --- | --- |
| `CLAIM_RECEIVED` | `CLAIM_RECEIVED` | matching interaction |
| `CLAIM_RECEIVED` | ` claim_received ` | matching interaction |
| `CLAIM_RECEIVED` | empty/whitespace | no match |
| missing/empty | any non-empty input | no match |
| `CLAIM_RECEIVED` on inactive interaction | `claim_received` | matching inactive interaction |
| no configured match | `unknown` | no match |

## Transaction Contract

SDK transaction requests and their serialized JSON remain unchanged. The
customer resolves the platform interaction identity before submission:

```text
fetch interaction catalog
    -> find interaction by sourceCode
    -> read interaction.id
    -> submit transaction with interactionId
```

The resolved ID is the only interaction identifier sent to Client API. The SDK
must not automatically populate, serialize, or retain the source code on the
transaction request.

Client API remains authoritative for verifying that the interaction ID belongs
to the target Workstream and is eligible for submission. Therefore, a lookup
may successfully return an inactive or archived interaction while a later
transaction submission correctly fails.

## Customer Usage Pattern

Representative Go usage:

```go
catalog, err := client.GetWorkstreamInteractions(ctx, workstreamID)
if err != nil {
    return err
}

interaction := catalog.FindInteractionBySourceCode("CLAIM_RECEIVED")
if interaction == nil {
    return errInteractionNotConfigured
}

_, err = client.SubmitTransaction(ctx, operon.TransactionRequest{
    WorkstreamID:  workstreamID,
    InteractionID: interaction.ID,
    // Existing transaction fields remain unchanged.
})
```

Each language README must provide its idiomatic equivalent and explain:

- source code is Workstream interaction configuration;
- the helper searches the complete catalog returned by the fetch;
- direct interaction-ID integration remains valid;
- cloned Workstreams preserve source codes but contain new interaction IDs; and
- successful lookup does not bypass Client API status or membership validation.

## Fetch Surfaces

All existing ways of fetching `WorkstreamInteractionsResponse` must expose the
new model field, including the primary authenticated client and PAT helpers
where both exist. No new endpoint or fetch method is required.

Decoding behavior must be consistent whether the payload came from:

- the language's normal SDK client;
- its PAT interaction-catalog helper; or
- direct construction/deserialization in customer code.

## Testing Requirements

Every SDK must add native tests for the shared behavioral contract.

### Model and decoding tests

- Decode a catalog fixture containing `sourceCode` and expose the value through
  the public model.
- Decode a catalog fixture without `sourceCode` without error.
- Verify primary-client catalog decoding retains the field.
- Verify PAT catalog decoding retains the field where that SDK exposes a PAT
  fetch surface.
- Preserve existing workstream/channel alias normalization.

### Lookup tests

- Exact match returns the interaction.
- Mixed-case input returns the interaction.
- Surrounding input whitespace is ignored.
- Surrounding model-value whitespace is ignored defensively.
- Empty and whitespace-only input return no match.
- Missing, empty, and whitespace-only model values do not match.
- Unknown input returns no match.
- Empty catalog returns no match.
- Nil/undefined/null response handling is verified where supported by the
  public signature.
- The first catalog match is returned if a fixture contains duplicates.
- Active, inactive, archived, status-missing, and unknown-future-status
  interactions are all discoverable.
- The response and interactions are not mutated.
- Lookup causes no additional fetch.

### Transaction regression tests

- Existing transaction request types do not gain a source-code property.
- Serialized transaction JSON does not contain `sourceCode` or
  `interactionSourceCode`.
- Submission still sends the resolved value as `interactionId`.
- Lookup itself performs no HTTP request.

### Documentation checks

- The repository root README and all language READMEs list the new model
  property and helper, including the separately published Python and Rust
  package READMEs.
- Every language includes a fetch-resolve-submit example.
- Examples do not place source code in transaction payloads.

## Cross-Language Completion Criteria

Phase 2 is functionally complete only when:

1. All six public models and lookup APIs match this contract.
2. All six native behavioral test suites pass.
3. Each SDK's normal build, lint, formatting, and package verification passes.
4. Documentation is consistent across languages.
5. All six package manifests use version `1.5.0`, and the coordinated release
   process completes for all six packages.
6. Release notes describe the model addition, helper, clone-safe integration
   purpose, unchanged transaction wire contract, and direct-construction
   considerations.

The coordinated Phase 2 release version is `1.5.0`. Task decomposition,
file-by-file implementation steps, publishing commands, and release scheduling
belong to the Phase 2 SDK worker's implementation and release plans. They are
intentionally not specified here.

## Compatibility

Version `1.5.0` is a minor release containing a public model enhancement. The
model addition is additive for normal deserialization. Existing customers may
continue supplying interaction IDs directly and need not configure source
codes.

Customers who directly construct `WorkstreamInteraction` values may need to
update Go unkeyed literals or Rust struct literals for the new field. Java must
retain the pre-v1.5.0 constructor overload described above. These accepted
construction considerations must be called out explicitly in the v1.5.0
release notes; they do not change the transaction wire contract.

The helper does not cache IDs. Customers choose when to fetch or refresh a
catalog. This avoids hidden staleness behavior when an administrator changes a
source code, clones a Workstream, or changes interaction status.

An administrator changing or clearing a source code may break integrations
that resolve by that code. SDK documentation should describe source codes as
stable integration configuration even though the platform permits edits.

## Phase Boundary

The SDK worker owns all implementation planning, code changes, verification,
versioning, and publishing described by this specification. The Phase 1
platform worker owns only the server, Console, clone, event, and analytics
changes required to make the catalog contract available.
