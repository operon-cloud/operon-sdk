# Operon SDK

Official client libraries for submitting verifiable transactions, reading
Workstream configuration, and using Operon signature and session APIs.

## SDKs

All SDKs implement the coordinated `1.5.0` contract.

| Language | Package | Install |
| --- | --- | --- |
| Go | `github.com/operon-cloud/operon-sdk/go` | `go get github.com/operon-cloud/operon-sdk/go@v1.5.0` |
| Node.js | `@operoncloud/operon-sdk` | `npm install @operoncloud/operon-sdk@1.5.0` |
| Python | `operon-sdk` | `pip install operon-sdk==1.5.0` |
| Java | `cloud.operon:operon-sdk` | Maven/Gradle version `1.5.0` |
| .NET | `Operon.Sdk` | `dotnet add package Operon.Sdk --version 1.5.0` |
| Rust | `operon-sdk` | Cargo version `1.5.0` |

These public guides are for server-side external M2M integrations using
Operon-issued client credentials.

Language guides:

- [Go](go/README.md)
- [Node.js](node/README.md)
- [Python](python/README.md)
- [Java](java/README.md)
- [.NET](dotnet/README.md)
- [Rust](rust/README.md)

## Clone-safe transaction workflow

Operon generates Workstream state and interaction IDs. When a Workstream is
cloned, the clone receives new IDs while retaining its configured source codes.
Build a transaction from the current catalog rather than copying IDs from the
source Workstream:

1. Fetch the Workstream and resolve `READY_FOR_REVIEW` to its `stateId`.
2. Fetch the complete interaction catalog and resolve `CLAIM_REVIEWED` to its
   `interactionId`.
3. Submit correlation `case-123`, 37 active seconds, and payload
   `{"caseId":"case-123"}`.

Only the resolved IDs are serialized into the transaction. Source codes are
discovery metadata, never transaction fields. Lookup trims whitespace, is
case-insensitive, returns the first catalog match, and does not filter by
status. A successful lookup can still be rejected by Client API for Workstream
membership, ownership, or submission eligibility.

If an administrator changes a mapping, refresh the catalog and fail clearly
when the code is no longer present; there is no implicit stale-ID fallback.
Direct state-ID and interaction-ID submission remains supported.

## Language cookbooks

- [Go](go/README.md#complete-quickstart)
- [Node.js](node/README.md#complete-quickstart)
- [Python](python/README.md#complete-quickstart)
- [Java](java/README.md#complete-quickstart)
- [.NET](dotnet/README.md#complete-quickstart)
- [Rust](rust/README.md#complete-quickstart)

### Language-native interaction lookup APIs

| SDK | Interaction model enhancement | Response lookup |
| --- | --- | --- |
| Go | `WorkstreamInteraction.SourceCode` | `FindInteractionBySourceCode` |
| Node.js | `WorkstreamInteraction.sourceCode` | `findWorkstreamInteractionBySourceCode` |
| Python | `WorkstreamInteraction.source_code` | `find_interaction_by_source_code` |
| Java | `WorkstreamInteraction.sourceCode()` | `findInteractionBySourceCode` |
| .NET | `WorkstreamInteraction.SourceCode` | `FindInteractionBySourceCode` |
| Rust | `WorkstreamInteraction::source_code` | `find_interaction_by_source_code` |

Interaction `sourceCode` is stable Workstream configuration intended for
integration lookup. The helper searches the complete interaction catalog
returned by the fetch at that point in time, without filtering by status.
Cloned Workstreams preserve configured source codes but receive new
interaction IDs. Resolve the code to an interaction, then submit only its
`interactionId`. Direct interaction-ID integrations remain supported, and
Client API still validates Workstream membership and submission eligibility.

## Development

Each language directory contains its own build and test commands. The coordinated
release gate runs all suites, linters, package builds, and artifact inspections
before tags or registry publication.

## Security

Do not commit client secrets, bearer tokens, Central credentials, or signing
material. Use environment variables or your deployment platform's secret store.
Report security issues through the contact path at
[operon.cloud](https://operon.cloud).

## License

Apache-2.0. See [LICENSE](LICENSE).
