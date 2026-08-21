# SDK README Cookbook Design

Date: 2026-08-21
Status: Approved design; pending written-spec review
Release documented: 1.5.0

## Owning Repository

This design governs customer-facing README documentation in:

```text
/Users/pavelgrebenshikov/Projects/trustoperon/operon-sdk
```

The SDK implementations and server behavior already support the documented
features. This work changes documentation only; it does not change SDK behavior,
public APIs, wire contracts, or package versions.

## Problem

The six SDK READMEs contain broadly equivalent examples, but they are not yet a
coherent cross-language cookbook:

- the primary transaction examples assume a `client` initialized elsewhere;
- lifecycle and cleanup are demonstrated inconsistently;
- state lookup, interaction lookup, movement filtering, and submission are
  combined without a clear end-to-end narrative;
- direct-ID and clone-safe source-code integrations are described mostly in
  prose rather than as separate use cases;
- Go has supplemental guides that the other SDKs do not have, and its
  transaction guide still presents a literal interaction ID as the main path;
- advanced capabilities exist in all six SDKs but are difficult to discover;
- future edits can make examples drift even when the APIs remain functionally
  equivalent.

Users should be able to select any supported language and see the same workflow,
business values, outcome, and warnings expressed in that language's normal
syntax.

## Goals

1. Provide one copy-paste-oriented, end-to-end quickstart in every language
   README.
2. Teach clone-safe Workstream state and interaction resolution by source code.
3. Provide a synchronized cookbook for the important shared SDK capabilities.
4. Preserve language-native syntax, asynchronous patterns, and cleanup.
5. Make direct interaction-ID submission an explicit supported alternative.
6. Keep the root README concise and make it the shared conceptual entry point.
7. Establish a reviewable parity contract for the six language packs.

## Non-Goals

- Do not change an SDK implementation, test contract, model, endpoint, or wire
  payload.
- Do not add a new abstraction solely to make snippets textually identical.
- Do not generate README files or introduce a documentation-generation
  toolchain.
- Do not create complete applications, framework integrations, or production
  deployment guides.
- Do not document features unavailable in any one of the six SDKs as if they
  were cross-language use cases.
- Do not duplicate every API detail already represented by types and native API
  documentation.
- Do not make a live Operon environment or live credentials a prerequisite for
  static documentation verification.

## Considered Approaches

### 1. Synchronized README cookbooks

Put the complete quickstart and compact cookbook directly in every language
README. Keep headings, use-case order, business inputs, outcomes, and warnings
the same while translating syntax idiomatically.

This is the selected approach. Package-registry visitors see useful examples
immediately, and parity remains visible during normal code review.

### 2. One central cookbook with language links

Put all detailed workflows in a shared document and keep language READMEs
minimal. This reduces duplication but makes registry READMEs less useful and
forces users away from their package's primary documentation.

### 3. Generated READMEs from a shared template

Generate each README from a language-neutral scenario definition. This could
enforce structure mechanically, but it adds a documentation toolchain and makes
small idiomatic improvements harder. That complexity is not justified for six
maintained SDKs.

## Documentation Topology

### Root README

The repository root `README.md` is the common entry point. It must:

- retain the supported-language and installation overview;
- explain the source-code-based transaction workflow once;
- explain why source codes remain stable when a Workstream is cloned while
  platform-generated IDs change;
- summarize the shared lookup and submission behavior;
- link directly to each language's complete quickstart and cookbook; and
- avoid embedding six large language-specific code samples.

### Language READMEs

These files are the package-level cookbooks:

- `go/README.md`
- `node/README.md`
- `python/README.md`
- `java/README.md`
- `dotnet/README.md`
- `rust/README.md`

Every file must use the canonical structure and use-case order defined below.
Language-native names and control flow are required; literal textual equality
of source code is not.

### Packaged README copies

The following pairs must remain byte-identical so repository and packaged
documentation cannot diverge:

- `python/README.md` and `python/operon_sdk/README.md`
- `rust/README.md` and `rust/operon-sdk/README.md`

### Supplemental Go documentation

The existing documents under `docs/go/` remain supplemental, deeper references.
They do not supersede the synchronized README cookbook. At minimum,
`docs/go/transactions.md` must use the same source-code-first workflow and
release version as the Go README. Existing signing, discovery, and validation
guides may be linked from the Go README where useful, but do not need equivalents
created for the other languages in this scope.

## Canonical Language README Structure

Every language README must present these sections in this order:

1. Install
2. Complete quickstart
3. Authentication alternatives
   1. Injected token provider
   2. Personal access token (PAT)
4. Cookbook
   1. Refresh catalogs and resolve source codes
   2. Submit with known IDs
   3. Fetch and filter movement interactions
   4. Fetch Workstream participants
   5. Generate and validate signatures
   6. Validate a session and configure heartbeat
   7. Submit using PAT helpers
5. Lookup and submission behavior
6. API summary
7. Development and packaging

Equivalent subheadings may use normal capitalization for the language, but
their meaning and order must not differ.

## Canonical Sample Contract

All six quickstarts and applicable cookbook recipes use these exact business
values:

| Concept | Canonical value |
| --- | --- |
| Client ID environment variable | `OPERON_CLIENT_ID` |
| Client secret environment variable | `OPERON_CLIENT_SECRET` |
| PAT environment variable | `OPERON_PAT` |
| State source code | `READY_FOR_REVIEW` |
| Interaction source code | `CLAIM_REVIEWED` |
| Correlation ID | `case-123` |
| Active time | `37` seconds |
| Payload | `{"caseId":"case-123"}` |

Examples must not invent a fixed success response from the server. They may
show how to read or print a transaction identifier or status exposed by the
language's real response type.

## Complete Quickstart

The quickstart is a single coherent program or program body, not unrelated
fragments. After the documented package installation and environment variables
are supplied, a user must be able to copy it without filling in omitted imports,
undefined variables, pseudocode, or ellipses. It must show this exact conceptual
flow:

1. Read client credentials from the canonical environment variables.
2. Configure and initialize the client.
3. Fetch the authenticated Workstream and its state catalog.
4. Resolve `READY_FOR_REVIEW` to a platform state ID.
5. Fetch the Workstream interaction catalog.
6. Resolve `CLAIM_REVIEWED` to a platform interaction ID.
7. Build a transaction with the resolved IDs, `case-123`, 37 active seconds,
   and the canonical payload.
8. Submit the transaction.
9. Expose a useful result without asserting an invented server value.
10. Close or dispose of the client correctly, including the error path.

The example must follow the SDK's real lifecycle convention:

- Go uses contextual calls and deferred close handling.
- Node.js uses `async`/`await` and closes the client in `finally`.
- Python uses its supported asynchronous lifecycle while still performing any
  explicit initialization required by the actual client contract.
- Java uses one client lifetime covering initialization through submission and
  closes it with the language's supported resource-management pattern.
- .NET uses asynchronous disposal.
- Rust propagates errors idiomatically and closes the client on the demonstrated
  execution path.

The README must state that omitting an explicit Workstream ID relies on the
authenticated token's Workstream context. If a language shows an explicit
override, it must describe it as an override rather than introduce a different
business scenario.

## Authentication Alternatives

Authentication examples are setup recipes, not copies of the transaction
quickstart.

### Injected token provider

Each README must show the smallest real language-native token-provider shape
and how it is supplied to configuration. The text must explain that the caller
owns token acquisition and refresh while the SDK uses the returned token for
the same operations shown in the quickstart.

### Personal access token

Each README must show PAT configuration or PAT helper entry points using
`OPERON_PAT`. The section must explain that PAT helpers can fetch Workstream
metadata and catalogs without implying that a long-lived PAT is the only or
preferred production authentication mechanism.

## Cookbook Use Cases

Cookbook recipes assume an initialized variable named `client` unless the API
is a standalone PAT helper. Each recipe must contain:

1. a one-sentence statement of when to use it;
2. one compact code sample;
3. the expected conceptual outcome; and
4. only the caveats relevant to that use case.

Authentication and full client construction must not be repeated in every
recipe.

### UC-01: Refresh catalogs and resolve source codes

Fetch a fresh Workstream and interaction catalog, then resolve
`READY_FOR_REVIEW` and `CLAIM_REVIEWED`. Explain that catalog refresh is the
safe response to administrator changes and that source codes allow the same
integration configuration to work against a cloned Workstream whose generated
IDs differ.

Do not cache source-code-to-ID mappings indefinitely or silently replace a
missing mapping with an old literal ID.

### UC-02: Submit with known IDs

Show direct state-ID and interaction-ID submission as a deliberate alternative
for callers that already own authoritative IDs. Use the same correlation ID,
active time, and payload as the quickstart. The text must not describe direct
IDs as deprecated.

### UC-03: Fetch and filter movement interactions

Fetch the interaction catalog and demonstrate how the SDK's public model can be
used to identify or inspect movement interactions. The recipe must use the same
catalog terminology and describe the same result in each language; filtering
syntax may differ.

### UC-04: Fetch Workstream participants

Fetch the participant catalog and show how to inspect the returned participant
identity data. The recipe must not invent a participant identifier that the
server is expected to return.

### UC-05: Generate and validate signatures

Generate signature headers over the exact UTF-8 bytes of the canonical payload,
then validate those headers using the SDK's corresponding public validation
operation. The outcome is local confirmation that the generated signature and
payload match; the recipe must not imply that local validation submits a
transaction.

### UC-06: Validate a session and configure heartbeat

Show the real session-validation entry point and the real heartbeat configuration
fields for the language. Keep runtime behavior concise: validation checks session
state, while heartbeat configuration controls ongoing client session upkeep.
The lifecycle example must make cleanup visible so background activity is not
left running.

### UC-07: Submit using PAT helpers

Using `OPERON_PAT`, fetch the Workstream and interaction catalog through the
language's PAT helpers, resolve the canonical state and interaction source codes,
and submit the canonical transaction through the PAT submission helper. A PAT
recipe must not skip interaction lookup by substituting a hardcoded interaction
ID.

## Lookup and Submission Behavior

Every language README and the root overview must communicate the following same
contract, using concise language:

1. State and interaction lookup trims surrounding whitespace.
2. Lookup comparison is case-insensitive.
3. The first matching catalog entry is returned.
4. Lookup does not filter by active, inactive, archived, missing, or future
   status values.
5. Blank or unknown source codes return the language-native no-match result.
6. Source codes are discovery metadata and are not serialized in transaction
   JSON.
7. Only the resolved platform IDs are submitted.
8. Successful lookup does not bypass server-side membership, ownership, or
   eligibility validation.
9. Administrator changes can remove or replace mappings; integrations should
   fail clearly and refresh catalogs rather than use a stale implicit fallback.

## Error Handling Contract

The quickstart must handle missing mappings before constructing the transaction:

- missing `READY_FOR_REVIEW` produces a clear local error equivalent to
  `state mapping not configured`;
- missing `CLAIM_REVIEWED` produces a clear local error equivalent to
  `interaction mapping not configured`.

Exact exception or error types follow language conventions. The examples must
not catch and discard SDK or server errors. They must make clear that a later
submission can still fail even when both lookups succeeded, particularly if a
matched interaction is inactive, archived, unauthorized, or otherwise
ineligible.

## Cross-Language Parity Definition

Parity means all language packs have:

- the same section and recipe order;
- the same canonical business values;
- the same conceptual operations and expected outcomes;
- the same relevant warnings and failure behavior; and
- examples that call the real public surface of that SDK.

Parity does not require:

- identical identifiers where language naming conventions differ;
- identical exception, optional-value, cancellation, or resource-management
  syntax;
- identical imports or program scaffolding; or
- exposing a shared runtime abstraction.

The implementation review must include a matrix with one row for the complete
quickstart, both authentication alternatives, and UC-01 through UC-07, and one
column for each of Go, Node.js, Python, Java, .NET, and Rust. Every cell must
point to the corresponding README heading and be complete before landing.

## Verification Strategy

Documentation verification must include:

1. Confirm that every referenced method, model field, constructor, builder,
   helper, and response field exists in the current public SDK surface.
2. Run native formatting and static compile/build checks for the examples where
   this can be done without live credentials. If a snippet cannot be executed,
   verify it by compiling an equivalent non-networking fixture or against the
   package's existing tests and public types.
3. Run relevant native SDK tests to ensure documentation edits did not
   accidentally alter or expose packaging regressions.
4. Verify every installation sample resolves to release `1.5.0`.
5. Compare canonical headings, use-case order, constants, outcomes, and warnings
   across all six language READMEs.
6. Verify the Python README pair is byte-identical.
7. Verify the Rust README pair is byte-identical.
8. Verify the root README links to all six package-level cookbooks.
9. Verify the Go transaction guide matches the source-code-first workflow and
   does not contradict the Go README.
10. Run `git diff --check` and confirm the final diff contains documentation
    files only.

Live transaction submission is explicitly excluded from the documentation gate
because it would require customer credentials and mutate external state.

## Files Expected in the Documentation Change

The implementation may update:

- `README.md`
- `go/README.md`
- `node/README.md`
- `python/README.md`
- `python/operon_sdk/README.md`
- `java/README.md`
- `dotnet/README.md`
- `rust/README.md`
- `rust/operon-sdk/README.md`
- `docs/go/transactions.md`

Other supplemental Go documentation may receive link-only or terminology-only
corrections if required to eliminate a direct contradiction. SDK source,
tests, manifests, locks, and package metadata are outside scope.

## Acceptance Criteria

The README redesign is complete when:

1. The root overview and all six language packs follow this design.
2. Every language contains one coherent source-code-first transaction
   quickstart with correct lifecycle handling.
3. Authentication alternatives and UC-01 through UC-07 are present in the same
   order and describe the same business outcomes.
4. All canonical values and lookup/submission warnings match.
5. Direct-ID submission remains clearly supported.
6. All documented calls match real public SDK APIs.
7. The Python and Rust packaged README pairs are byte-identical.
8. The Go transaction guide agrees with the Go README.
9. The verification strategy passes without requiring live credentials or
   mutating external state.
10. The final change is documentation-only.
