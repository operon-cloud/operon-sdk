# Operon Go SDK

Use the Go SDK to tell Operon what happens in your application. When a request
arrives, you can record when work starts, who takes ownership, and what gets
decided. Operon groups those events into a Case using the ID your application
already has.

## Installation

From your application's Go module, install the v2.0.0 revision with optional event IDs.

```bash
go get github.com/operon-cloud/operon-sdk/go/v2@go-sdk-v2.0.0-optional-event-id
```

Go records this revision as a pseudo-version in `go.mod`. The original
`@v2.0.0` still installs the initial release. Use
`github.com/operon-cloud/operon-sdk/go/v2` for imports.

## Report case activity

In Console, create a Workstream M2M client for an active Observation Workstream.
Enable **Observations** under **Allowed APIs**, associate your integration's
source DID, and enable capture for the event types you plan to report. Set
`OPERON_CLIENT_ID` and `OPERON_CLIENT_SECRET` in your application's environment.
Reuse the resulting `Client` across requests. `client.Workstream()` uses the
Workstream assigned to those credentials.

The examples follow selected rows for `REQ-001` from the
[customer workbook](../examples/request-review-four-tabs.xlsx). They use
fictional names and adapt the workbook's self-assignment into a handoff
between two people.

| Workbook tab | Go call | What to carry over |
| --- | --- | --- |
| Cases | `CreateCase` | Join `case_id` and `tags` to the first Movement for that case. |
| Movements | `CreateCase` for the opening row, then `ReportMovement` | Destination state and optional movement reason, each with its code and name. |
| Assignments | `ReportAssignment` | Queue and assignee operations, with the destination IDs and names for each set. |
| Decisions | `ReportDecision` | Decision code and name, plus reason code and name when supplied. |

A movement needs a state code or saved state ID. An assignment needs at
least one queue or assignee operation. A decision needs a decision code
or saved decision type ID.

Every report requires your application's case ID (`CaseCorrelationID`) and
event timestamp (`OccurredAt`). These correspond to `case_id` and `timestamp`
on all three event tabs. If your source has an `event_id`, pass it as
`EventCorrelationID`. Otherwise, leave the field unset. Operon generates an ID
and returns it in `receipt.SourceEventID`. Submitting again without an event ID
generates another ID, even for the same case and timestamp.
Use `ActorExternalID` and `ActorName` for `actor_id` and `actor_name`.
For `active_time_seconds`, leave `ActiveTimeSeconds` nil for a blank cell
and pass a pointer to zero for a measured zero.

### Open a case

In the workbook, `REQ-001` has two tags. Its first Movement is event
`REQ-001-0001`, when Maya Patel opened it in Draft. Send that Movement
once with both tags. New actor IDs can be used on first report. The optional
name records what your source called the actor at the time.

```go
package main

import (
	"context"
	"fmt"
	"os"
	"time"

	operon "github.com/operon-cloud/operon-sdk/go/v2"
)

func main() {
	ctx := context.Background()
	client, err := operon.NewClient(operon.Config{
		ClientID:     os.Getenv("OPERON_CLIENT_ID"),
		ClientSecret: os.Getenv("OPERON_CLIENT_SECRET"),
	})
	if err != nil {
		panic(err)
	}
	defer client.Close()

	ws := client.Workstream()
	receipt, err := ws.CreateCase(ctx, operon.Movement{
		EventCorrelationID: "REQ-001-0001",
		CaseCorrelationID:  "REQ-001",
		OccurredAt:         time.Date(2026, time.November, 25, 21, 14, 27, 815824798, time.UTC),
		ActorExternalID:    "sandbox-requester",
		ActorName:          "Maya Patel",
		StateCode:          "DRAFT",
		StateName:          "Draft",
	}, []string{"lineOfBusiness:Services", "customerCategory:Enterprise"})
	if err != nil {
		panic(err)
	}
	fmt.Println(receipt.ReceiptID)
}
```

Publication creates the Case for a new source Case ID. If the Case already
exists for this source, publication adds the Movement to that Case. Tags use
`name:value` strings and merge into the Case. Matching ignores letter case
across the full pair, so two different values can share a name. Pass `nil`
or an empty slice to preserve existing tags.

### Report case activities as observations

Your application can report three kinds of observations as a case progresses.
A **movement** records which state the case entered. An **assignment** records
a change to its queue or assignee. A **decision** records an outcome for the
case or an item within it. The examples use the same `ws` and `ctx` from
the opening example.

#### Movement

Maya Patel moves the request into review. The workbook provides
`REQ-001-0005` for this movement. The example leaves it out to show how
Operon generates an event ID.

```go
movementReceipt, err := ws.ReportMovement(ctx, operon.Movement{
	CaseCorrelationID: "REQ-001",
	OccurredAt:        time.Date(2026, time.November, 27, 13, 53, 17, 352552827, time.UTC),
	ActorExternalID:   "sandbox-requester",
	ActorName:         "Maya Patel",
	StateCode:         "IN_REVIEW",
	StateName:         "In Review",
})
if err != nil {
	panic(err)
}
fmt.Println(movementReceipt.SourceEventID)
```

#### Assignment

Daniel Brooks assigns the case to Elena Ruiz. Daniel is the actor because he
made the change. Elena is the assignee because she receives the work. The
queue stays the same.

```go
if _, err := ws.ReportAssignment(ctx, operon.Assignment{
	EventCorrelationID: "REQ-001-0006",
	CaseCorrelationID:  "REQ-001",
	OccurredAt:         time.Date(2026, time.November, 27, 13, 53, 17, 352552827, time.UTC),
	ActorExternalID:    "review-coordinator-17",
	ActorName:          "Daniel Brooks",
	AssigneeOperation:  operon.AssignmentSet,
	AssigneeExternalID: "sandbox-reviewer",
	AssigneeName:       "Elena Ruiz",
}); err != nil {
	panic(err)
}
```

For a row that sets the queue, supply `QueueOperation: operon.AssignmentSet`,
the queue's `QueueExternalID`, and its optional `QueueName`. To clear the
queue or assignee, use `AssignmentClear` and omit both the ID and the name
for that role. Omitting the operation keeps its current value.
Later reports can use a new name for the same ID. Earlier events keep the
name recorded at the time.

#### Decision

Elena Ruiz approves the request. Use `ReportDecision` to record her decision.
The reason fields are blank in the workbook, so the example omits them.
Set `ChildID` when the decision applies to one item within the case.

```go
if _, err := ws.ReportDecision(ctx, operon.Decision{
	EventCorrelationID: "REQ-001-0007",
	CaseCorrelationID:  "REQ-001",
	OccurredAt:         time.Date(2026, time.November, 28, 5, 38, 11, 74589644, time.UTC),
	ActorExternalID:    "sandbox-reviewer",
	ActorName:          "Elena Ruiz",
	DecisionCode:       "APPROVED",
	DecisionName:       "Approved",
}); err != nil {
	panic(err)
}
```

### Add case tags later

The workbook stores tags on its Cases tab. In a running integration, you may
learn a tag after opening the case. Include it with the event that established
it. For example, if a new decision identifies an expedited request, call
`ws.ReportDecision(ctx, decision, "priority:expedited")`. `ReportMovement`
and `ReportAssignment` accept the same optional arguments. To send an
existing slice, pass `tags...`. Omitting tags leaves the Case's tags as they are.

### Read configuration, receipts, and cases

Call `ws.GetConfiguration(ctx)` for the Workstream's capture settings and
its states, systems, movement reasons, decision types, decision reasons,
and resources. Use source codes when your application has them, or use
catalog IDs for saved entries. `config.StatesForSystem(systemID)` finds the
states mapped to a configured system. To select a saved Operon resource, use
`ActorResourceID`, `QueueResourceID`, or `AssigneeResourceID` with the
`ResourceID` from `config.Resources`. Choose one ID per role. The optional
name works with either ID. When sending your own IDs, you can skip the
directory lookup.

Each report returns a receipt. Acceptance means the event is queued for
publication. Call `ws.GetReceipt(ctx, receipt.ReceiptID)` to check its status while
publication is pending. If processing fails, the receipt includes a failure
code. When Operon includes its platform Case ID, read it from `receipt.CaseID`.
This field is empty when omitted. `receipt.CaseCorrelationID` carries your
application's case ID. After successful publication, the receipt can expire.
To look up the published case, use `ws.LookupCaseByCorrelationID(ctx, "REQ-001")`
with your application's ID or `ws.GetCase(ctx, receipt.CaseID)` when you have
Operon's ID. Use `ws.ListCases(ctx)` for recent cases and
`ws.GetCaseHistory(ctx, caseID)` for event history. The history call returns
`CASE_HISTORY_TOO_LARGE` if the history exceeds the response limit.

## Authentication

External integrations use Operon-issued client credentials. The SDK exchanges
them for short-lived access tokens and manages renewal. Store credentials in a
server-side secret manager; never embed them in browser or mobile code.
Create the scoped M2M client as described in
[Activate and connect](https://console.operon.cloud/getting-started-guide#activate-and-connect).

## Client lifecycle

Create one `Client` per Operon credential configuration and reuse it for the
application lifetime. Call `Init` once during startup to surface authentication
errors early, or let the first report initialize the client. The client caches
and renews access tokens automatically. Call `Close` once during application
shutdown. In serverless code, create the client at package scope so warm
invocations can reuse it; use separate clients for separate credential sets.

## Development and packaging

Run these commands from the `go/` directory:

```bash
go test ./...
go vet ./...
```

The module is released as `github.com/operon-cloud/operon-sdk/go/v2` and is
licensed under MIT.
