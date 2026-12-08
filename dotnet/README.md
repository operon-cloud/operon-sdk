# Operon .NET SDK

Use the .NET 8 SDK to report when a request changes state, changes ownership,
or receives a decision. Operon groups those events into a Case using the ID
your application already has.

## Installation

Download `Operon.Sdk.2.0.0.nupkg` from the
[v2.0.0 release](https://github.com/operon-cloud/operon-sdk/releases/tag/v2.0.0).
Add the download directory as a NuGet source, then install the package from
your application's project directory.

```bash
dotnet nuget add source /path/to/downloads --name operon-sdk-release
dotnet add package Operon.Sdk --version 2.0.0
```

## Report case activity

In Console, create a Workstream M2M client for an active Observation Workstream.
Enable **Observations** under **Allowed APIs**, associate your integration's
source DID, and enable capture for the event types you plan to report. Set
`OPERON_CLIENT_ID` and `OPERON_CLIENT_SECRET` in your application's environment.
Reuse one `OperonClient` and access the credential's Workstream through
`client.Workstream`.

The examples follow selected rows for `REQ-001` from the
[customer workbook](https://github.com/operon-cloud/operon-sdk/blob/main/examples/request-review-four-tabs.xlsx). They use
fictional names and adapt the workbook's self-assignment into a handoff
between two people.

| Workbook tab | .NET call | What to carry over |
| --- | --- | --- |
| Cases | `CreateCaseAsync` | Join `case_id` and `tags` to the first Movement for that case. |
| Movements | `CreateCaseAsync` for the opening row, then `ReportMovementAsync` | Destination state and optional movement reason, each with its code and name. |
| Assignments | `ReportAssignmentAsync` | Queue and assignee operations, with destination IDs and names for each set. |
| Decisions | `ReportDecisionAsync` | Decision code and name, plus reason code and name when supplied. |

A movement needs a state code or saved state ID. An assignment needs at
least one queue or assignee operation. A decision needs a decision code
or saved decision type ID.

Every report requires your application's case ID (`CaseCorrelationId`) and
event timestamp (`OccurredAt`). These correspond to `case_id` and `timestamp`
on the three event tabs. Map `event_id` to `EventCorrelationId` when available.
If you omit it or pass an empty string, Operon generates an ID and returns it
in `receipt.SourceEventId`. Repeating a report without an event ID generates
another ID, even for the same case and timestamp. Map `actor_id` and
`actor_name` to `ActorExternalId` and `ActorName`. Leave `ActiveTimeSeconds`
null for a blank cell and pass `0` for a measured zero.

### Open a case

In the workbook, Maya Patel opens `REQ-001` in Draft. Send the opening
Movement `REQ-001-0001` with the two Case tags. You can report new actor IDs
on the first event. The optional name records the source display name at that
time.

```csharp
using System;
using System.Globalization;
using Operon.Sdk;
using Operon.Sdk.Models;

await using var client = new OperonClient(new OperonConfig(
    clientId: Environment.GetEnvironmentVariable("OPERON_CLIENT_ID"),
    clientSecret: Environment.GetEnvironmentVariable("OPERON_CLIENT_SECRET")
));
var workstream = client.Workstream;

var opening = await workstream.CreateCaseAsync(new Movement
{
    EventCorrelationId = "REQ-001-0001",
    CaseCorrelationId = "REQ-001",
    OccurredAt = DateTimeOffset.Parse("2026-11-25T21:14:27.8158248Z", CultureInfo.InvariantCulture),
    ActorExternalId = "sandbox-requester",
    ActorName = "Maya Patel",
    StateCode = "DRAFT",
    StateName = "Draft"
}, new[] { "lineOfBusiness:Services", "customerCategory:Enterprise" });

Console.WriteLine(opening.ReceiptId);
```

Publication creates the Case for a new source case ID. For an existing Case,
it adds the Movement to that Case. Tags are `name:value` strings and merge
into the Case. Matching ignores letter case across the full pair, so
different values can share a name. Omitting tags preserves existing tags.

### Report case activities as observations

Add these examples to the same program to report what happens as the case
progresses. A movement records which state the case entered. An assignment
records a change to its queue or assignee. A decision records an outcome for
the case or an item within it.

#### Movement

Maya Patel moves the request into review. The workbook provides
`REQ-001-0005` for this movement. The example leaves it out to show how
Operon generates an event ID.

```csharp
var movement = await workstream.ReportMovementAsync(new Movement
{
    CaseCorrelationId = "REQ-001",
    OccurredAt = DateTimeOffset.Parse("2026-11-27T13:53:17.3525528Z", CultureInfo.InvariantCulture),
    ActorExternalId = "sandbox-requester",
    ActorName = "Maya Patel",
    StateCode = "IN_REVIEW",
    StateName = "In Review"
});

Console.WriteLine(movement.SourceEventId);
```

#### Assignment

Daniel Brooks assigns the case to Elena Ruiz. Daniel is the actor because he
makes the change. Elena is the assignee because she receives the work.
The queue stays the same.

```csharp
await workstream.ReportAssignmentAsync(new Assignment
{
    EventCorrelationId = "REQ-001-0006",
    CaseCorrelationId = "REQ-001",
    OccurredAt = DateTimeOffset.Parse("2026-11-27T13:53:17.3525528Z", CultureInfo.InvariantCulture),
    ActorExternalId = "review-coordinator-17",
    ActorName = "Daniel Brooks",
    AssigneeOperation = ObservationAssignmentOperation.Set,
    AssigneeExternalId = "sandbox-reviewer",
    AssigneeName = "Elena Ruiz"
});
```

For a queue set, supply `QueueOperation = ObservationAssignmentOperation.Set`,
the queue's `QueueExternalId`, and its optional `QueueName`. For a clear, use
`ObservationAssignmentOperation.Clear` and omit both IDs and the name for the
role. Omitting an operation keeps the current value. You can use a new name
for the same ID in a later report. Earlier events keep the name recorded at
the time.

#### Decision

Elena Ruiz approves the request. The workbook has blank reason fields for
this decision.

```csharp
var decision = new Decision
{
    EventCorrelationId = "REQ-001-0007",
    CaseCorrelationId = "REQ-001",
    OccurredAt = DateTimeOffset.Parse("2026-11-28T05:38:11.0745896Z", CultureInfo.InvariantCulture),
    ActorExternalId = "sandbox-reviewer",
    ActorName = "Elena Ruiz",
    DecisionCode = "APPROVED",
    DecisionName = "Approved"
};

await workstream.ReportDecisionAsync(decision);
```

### Add case tags later

If a later event establishes a tag, include it when you report that event.
For example, if the decision identifies an expedited request, use
`workstream.ReportDecisionAsync(decision, new[] { "priority:expedited" })`
as its submission call. Movement and assignment reports accept the same
optional argument.

### Read configuration, receipts, and cases

Call `GetConfigurationAsync` for the Workstream's name, capture settings,
states, systems, movement reasons, decision types, decision reasons, and
resources. Use source codes or saved catalog IDs. Call
`configuration.StatesForSystem(systemId)` for a system's mapped states.
Use `ActorResourceId`, `QueueResourceId`, or `AssigneeResourceId` to select
a saved Operon resource from `configuration.Resources` or
`ListResourcesAsync`. Choose one ID per role. The optional display name
works with either ID.

A receipt acknowledges that Operon queued the event for publication.
Call `GetReceiptAsync(receipt.ReceiptId)` while the receipt is available
to check its status. Failed receipts include a failure code.
`receipt.CaseId` carries the platform Case ID when available, and
`receipt.CaseCorrelationId` carries the source case ID. The receipt can
expire after publication.

Use `LookupCaseByCorrelationIdAsync("REQ-001")` to find the published Case
by your source ID, or `GetCaseAsync(caseId)` when you have the platform ID.
`ListCasesAsync` returns up to ten Cases ordered by latest activity.
Pass the platform ID to `GetCaseHistoryAsync` to read the full event history.

The history call returns `CASE_HISTORY_TOO_LARGE` if the history exceeds
the response limit.

## Authentication and lifecycle

The SDK exchanges server-side client credentials for short-lived access tokens
and manages renewal. Store credentials in a server-side secret manager.
See [Activate and connect](https://console.operon.cloud/getting-started-guide#activate-and-connect)
for scoped credential setup.

Create one `OperonClient` per credential configuration. Call `InitAsync` at
startup to surface authentication errors early, or let the first report
initialize the client. Dispose it when the application shuts down.

## Development and packaging

From the `dotnet/` directory:

```bash
dotnet test Operon.Sdk.Tests/Operon.Sdk.Tests.csproj
dotnet pack Operon.Sdk/Operon.Sdk.csproj -c Release
```

Licensed under MIT.
