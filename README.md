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

Language guides:

- [Go](go/README.md)
- [Node.js](node/README.md)
- [Python](python/README.md)
- [Java](java/README.md)
- [.NET](dotnet/README.md)
- [Rust](rust/README.md)

## Shared Contract

Each SDK supports either complete client credentials or a caller-injected token
provider. The two auth modes cannot be mixed. Injected providers own token
acquisition, caching, and refresh policy; the SDK normalizes each returned token
and fills absent metadata from JWT claims when available.

Transaction submission uses one token selected after interaction enrichment for
both managed signing and the final create request. The current token must carry
a participant DID when managed signing is used. Payload bytes are hashed locally
with SHA-256, and only the hash is sent over the transaction wire.

Workstream models expose state catalog fields and helpers for ID, name,
`sourceCode`, default-state, and active-state lookup. Resolve an upstream
`sourceCode` to a state ID before building a transaction; `sourceCode` itself is
Workstream configuration and is not a transaction field. Transaction models also
support non-negative active time, and interaction catalogs expose the `movement`
type constant.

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
