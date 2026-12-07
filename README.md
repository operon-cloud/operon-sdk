# Operon SDK

Use the Operon SDK to record what happens in your application. For example,
if your team handles requests, each request is a **case** with an ID in your
system. Its **Workstream** describes the process it follows.

With Go SDK v2, you can report when a case enters a new
state, who takes ownership, and what decision was made. Each report uses
the case ID you already have.

## SDKs

Choose a language for installation instructions and examples.

| Language | Package |
| --- | --- |
| [Go](go/README.md) | `github.com/operon-cloud/operon-sdk/go/v2` |
| [Node.js](node/README.md) | `@operoncloud/operon-sdk` |
| [Python](python/README.md) | `operon-sdk` |
| [Java](java/README.md) | `cloud.operon:operon-sdk` |
| [.NET](dotnet/README.md) | `Operon.Sdk` |
| [Rust](rust/README.md) | `operon-sdk` |

The SDKs run in your server-side application with Operon-issued client
credentials. For Workstream and credential setup, see the
[Operon.Cloud Getting Started Guide](https://console.operon.cloud/getting-started-guide).

## Report case activity in Go

The [request review workbook](examples/request-review-four-tabs.xlsx) shows
the same case activity you can report from Go. For case `REQ-001`, the
`Cases` tab supplies the case ID and tags. The first `Movements` row records
when the requester opened it in the Draft state. Pass that row and the
case tags to `CreateCase` once.

Use `ReportMovement` for subsequent state changes, `ReportAssignment` for
queue or assignee changes, and `ReportDecision` for decisions. Each call uses
the source row's timestamp and can include its actor and event ID. If the
source has no event ID, Operon generates one and returns it in the receipt.
You can send your own IDs
and names or select saved Operon resources. Later reports can also add case
tags as optional arguments.

The [Go quickstart](go/README.md#report-case-activity) follows the same case
using fictional names. Maya Patel opens the request. Daniel Brooks assigns it to
Elena Ruiz, who reviews it and records the approval.

## Development

Each language directory contains its own build and test commands. The coordinated
release gate runs all suites, linters, package builds, and artifact inspections
before tags or registry publication.

## Security

Keep client secrets and bearer tokens in environment variables or your
deployment platform's secret store.
Report security issues through the contact path at
[operon.cloud](https://operon.cloud).

## License

MIT. See [LICENSE](LICENSE).
