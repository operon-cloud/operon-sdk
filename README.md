# Operon SDK

Use the Operon SDK to record what happens in your application. For example,
if your team handles requests, each request is a **case** with an ID in your
system. Its **Workstream** describes the process it follows.

With SDK v2, you can report when a case enters a new state, who takes
ownership, and what decision was made. Each report uses the case ID you
already have.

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

Install Go through its Go guide. Download the other five SDKs from the
[v2.0.0 release](https://github.com/operon-cloud/operon-sdk/releases/tag/v2.0.0).

The SDKs run in your server-side application with Operon-issued client
credentials. For Workstream and credential setup, see the
[Operon.Cloud Getting Started Guide](https://console.operon.cloud/getting-started-guide).

## Report case activity

The [request review workbook](examples/request-review-four-tabs.xlsx) shows
the same case activity you can report from your application. For case
`REQ-001`, the `Cases` tab supplies the case ID and tags. The first
`Movements` row records when the requester opened it in the Draft state.
Use that row and the tags to open the case.

Report later state changes as movements, queue or assignee changes as
assignments, and outcomes as decisions. Each report uses the source row's
timestamp and can include its actor and event ID. If the source has no event
ID, Operon generates one and returns it in the receipt.
For actors, queues, and assignees, use your own IDs with optional names or
select saved Operon resources. Later reports can also add case tags.

The SDK guides follow this case using fictional names. Maya Patel opens the
request. Daniel Brooks assigns it to Elena Ruiz, who reviews it and records
the approval.

## Development

Each language guide includes its build, test, and packaging commands.

## Security

Keep client secrets and bearer tokens in environment variables or your
deployment platform's secret store.
Report security issues through the contact path at
[operon.cloud](https://operon.cloud).

## License

MIT. See [LICENSE](LICENSE).
