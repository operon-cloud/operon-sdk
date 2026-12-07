# Operon Go SDK

The Go SDK submits signed Operon transactions and provides Workstream, signature,
and DID utilities.

## Installation

```bash
go get github.com/operon-cloud/operon-sdk/go@v1.5.0
```

## Complete quickstart

See
[Reuse one client and submit in the Console guide](https://console.operon.cloud/getting-started-guide#sdk-integration)
for the setup and lifecycle behind this example.

Set `OPERON_CLIENT_ID` and `OPERON_CLIENT_SECRET`. Put both blocks below in the
same `main` package.

### 1. Create one reusable client

```go
package main

import (
	"context"
	"errors"
	"fmt"
	"os"

	operon "github.com/operon-cloud/operon-sdk/go"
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

	if err := client.Init(ctx); err != nil {
		panic(err)
	}

	if err := submitClaimReview(ctx, client); err != nil {
		panic(err)
	}
}
```

### 2. Submit transactions with the reusable client

Call this operation whenever work is completed; do not create another client
inside it.

```go
func submitClaimReview(ctx context.Context, client *operon.Client) error {
	workstream, err := client.GetWorkstream(ctx)
	if err != nil {
		return err
	}
	state := workstream.FindStateBySourceCode("READY_FOR_REVIEW")
	if state == nil {
		return errors.New("state mapping not configured")
	}

	interactions, err := client.GetWorkstreamInteractions(ctx)
	if err != nil {
		return err
	}
	interaction := interactions.FindInteractionBySourceCode("CLAIM_REVIEWED")
	if interaction == nil {
		return errors.New("interaction mapping not configured")
	}

	activeSeconds := 37
	transaction, err := client.SubmitTransaction(ctx, operon.TransactionRequest{
		CorrelationID:     "case-123",
		InteractionID:     interaction.ID,
		StateID:           state.ID,
		StateLabel:        state.Name,
		ActiveTimeSeconds: &activeSeconds,
		Payload:           []byte(`{"caseId":"case-123"}`),
	})
	if err != nil {
		return err
	}

	fmt.Println(transaction.ID)
	return nil
}
```

Omitting the optional Workstream ID argument makes the SDK use the authenticated
token's Workstream context; passing one explicitly overrides that context.

## Authentication

External integrations use Operon-issued client credentials. The SDK exchanges
them for short-lived access tokens and manages renewal. Store credentials in a
server-side secret manager; never embed them in browser or mobile code.
Create the scoped M2M client as described in
[Activate and connect](https://console.operon.cloud/getting-started-guide#activate-and-connect).

## Client lifecycle

Create one `Client` per Operon credential configuration and reuse it for the
application lifetime. Call `Init` once during startup to surface authentication
errors early. Client operations also initialize lazily, so do not create or
initialize a client for every request or transaction. The client caches and
renews access tokens automatically. Call `Close` once during application
shutdown. In serverless code, create the client at package scope so warm
invocations can reuse it; use separate clients for separate credential sets.

## Cookbook

### Resolve state and interaction code names to platform IDs

Configure and maintain these mappings using
[Source Codes in the Console guide](https://console.operon.cloud/getting-started-guide#source-codes).

Use this when administrators configure `sourceCode` code names and your
application must discover the current Operon platform IDs before submitting.
States are included in the Workstream response; interactions are returned by a
separate catalog call.

```go
workstream, err := client.GetWorkstream(ctx)
if err != nil {
	return err
}
state := workstream.FindStateBySourceCode("READY_FOR_REVIEW")
if state == nil {
	return errors.New("state mapping not configured")
}

interactions, err := client.GetWorkstreamInteractions(ctx)
if err != nil {
	return err
}
interaction := interactions.FindInteractionBySourceCode("CLAIM_REVIEWED")
if interaction == nil {
	return errors.New("interaction mapping not configured")
}
```

This produces the current `stateId` and `interactionId` values for the configured
code names. Cloned Workstreams can retain code names while receiving different
platform IDs; fetch freshly after administrative changes and fail clearly when
a mapping is absent—do not fall back implicitly to stale IDs.

### Submit using platform ID values

Use this when your integration configuration already stores the current
Workstream's Operon-generated state and interaction platform IDs. Do not place
state or interaction code names in the ID fields.

```go
platformStateID := "state-id-from-operon"
platformInteractionID := "interaction-id-from-operon"
activeSeconds := 37

transaction, err := client.SubmitTransaction(ctx, operon.TransactionRequest{
	CorrelationID:     "case-123",
	InteractionID:     platformInteractionID,
	StateID:           platformStateID,
	ActiveTimeSeconds: &activeSeconds,
	Payload:           []byte(`{"caseId":"case-123"}`),
})
if err != nil {
	return err
}
fmt.Println(transaction.ID)
```

This submits platform ID values directly and skips code-name lookup. The
integration is responsible for keeping stored IDs aligned with the intended
Workstream configuration.

### Fetch and filter Workstream states

The state catalog is part of the Workstream response; there is no separate
state-catalog request.

```go
workstream, err := client.GetWorkstream(ctx)
if err != nil {
	return err
}
for _, state := range workstream.ActiveStates() {
	fmt.Printf("active state: %s %s\n", state.ID, state.Name)
}
```

`ActiveStates` filters locally and preserves Workstream order. Fetch the
Workstream again when state configuration may have changed.

### Fetch and filter Workstream interactions

Use this when movement interactions need different application behavior from
touch interactions.

```go
interactions, err := client.GetWorkstreamInteractions(ctx)
if err != nil {
	return err
}
for _, interaction := range interactions.Interactions {
	if interaction.Type == operon.InteractionTypeMovement {
		fmt.Printf("movement interaction: %s %s\n", interaction.ID, interaction.Name)
	}
}
```

This identifies each configured movement interaction by ID and name. The catalog
can contain more than one movement interaction, so do not assume a single match.
Filtering is a client-side selection step and does not establish membership or
submission eligibility.

### Fetch Workstream participants

Use this when a workflow needs participant identifiers or DIDs from the
authenticated Workstream.

```go
participants, err := client.GetWorkstreamParticipants(ctx)
if err != nil {
	return err
}
for _, participant := range participants.Participants {
	fmt.Printf("participant %s has DID %s\n", participant.ID, participant.DID)
}
```

This exposes the returned participant IDs and DIDs for application selection.
Treat the data as a fetched catalog, not a hard-coded participant identity.

### Generate and validate signatures

Use this when passing a separately signed payload between Operon participants or
verifying received Operon signature headers.

```go
payload := []byte(`{"caseId":"case-123"}`)
headers, err := client.GenerateSignatureHeaders(ctx, payload, "")
if err != nil {
	return err
}
validation, err := client.ValidateSignatureHeaders(ctx, payload, headers)
if err != nil {
	return err
}
fmt.Println(validation.Status)
```

The SDK hashes the payload locally before validation, then sends the raw payload
bytes to the Operon verification endpoint; neither method submits a transaction.
The empty algorithm argument selects the client's configured signing algorithm.

## Lookup and submission behavior

`FindStateBySourceCode` and `FindInteractionBySourceCode` trim the input and
configured model (catalog) values, compare case-insensitively, and return the
first catalog match.
Blank or unknown codes return `nil`. Lookup does not filter by status: active,
inactive, archived, missing, and future status values remain discoverable.

Under the current Client API contract, `GetWorkstreamInteractions` returns the
complete interaction catalog at fetch time with `HasMore` set to `false`.

Source codes are discovery metadata and are not serialized in transaction JSON:
only resolved IDs are submitted. A successful lookup can still fail server-side
membership, ownership, or eligibility checks. Administrators can change or
clear mappings, so refresh and fail clearly instead of using a stale fallback.
Direct platform IDs remain valid when the integration stores current values for
the intended Workstream.

For transaction submission, the SDK hashes the payload locally and sends only
`payloadHash`; raw payload bytes remain in the caller process. Signature
validation separately sends the raw payload bytes to the Operon verification
endpoint after its local hash check. `ActiveTimeSeconds` is nonnegative.

## API summary

- `NewClient`, `Init`, `Close`, `GetWorkstream`, `GetWorkstreamInteractions`,
  `GetWorkstreamParticipants`, and `SubmitTransaction` are the main client APIs.
- `GenerateSignatureHeaders` and `ValidateSignatureHeaders` create and verify
  Operon signature headers.
- The Go `dids` package provides `Resolve` for DID documents and `VerifyJWS` for
  JWS verification, with `WithBaseURL`, `WithHTTPClient`, and `WithUserAgent`
  options.

### Record work with flat Observation requests

This source checkout adds flat Observation requests and Case reads. Use an
Operon environment that has the flat Client API contract deployed.

In Console, configure a Workstream M2M client with a source DID and the
**Observations** grant. The API uses the DID to identify the integration that
submitted the event. A Participant link is optional, and each request uses the
normal OAuth bearer token. Create a new SDK client after changing the binding
or grants to obtain a fresh token. A flat write with a missing source DID
returns `403 SOURCE_DID_REQUIRED`.

Fetch `GetObservationConfiguration` for capture settings and the state, reason,
decision, and System catalogs. Prefer the source code when available. Use the
catalog ID for an uncoded entry or when selecting a specific record. Use
`ListObservationResources` to obtain the Workstream Resource IDs used for
actors, queues, and assignees.

System entries expose their configured `StateIDs`. Call
`config.StatesForSystem(system.ID)` to resolve those IDs against the State
catalog from the same configuration response. An omitted or empty `StateIDs`
slice means the System has no configured mapping. Participant lists expose
the same IDs for callers that use those endpoints.

```go
receipt, err := client.SubmitFlatMovement(ctx, operon.FlatMovementRequest{
    FlatObservationEvent: operon.FlatObservationEvent{
        EventCorrelationID: "event-845",
        CaseCorrelationID:  "case-123",
        OccurredAt:        time.Date(2026, 12, 1, 14, 9, 0, 0, time.UTC),
    },
    StateCode: "READY_FOR_REVIEW",
})
```

Use `SubmitFlatAssignment` to set or clear the queue and assignee. Omit an
operation to keep the corresponding queue or assignee.

Use `SubmitFlatDecision` to record a decision. Set `ChildID` to the source
system's ID for an item within the case, such as a service line. Leave it empty
for a case-level decision. Select the decision type with `DecisionCode` or
`DecisionTypeID`. Raw decision codes are accepted, and System is optional.

Use a nil `ActiveTimeSeconds` when duration is unmeasured and a pointer to zero
for a measured zero. Operon derives prior state and ownership from the
case history.

Keep the original event correlation ID, case correlation ID, timestamp, and
payload when retrying. `GetObservationReceipt` returns the submission's
publication status. A failed receipt carries `FailureCode`.

Finish pending submissions that use `subjectSourceId` before switching to
`childId`. Renaming the field on replay changes the evidence digest and can
return `409 OBSERVATION_CONFLICT`. Use `ChildID` after the environment completes
its backend and BigQuery cutover. After cutover, the API rejects a request that
includes `subjectSourceId` with `400 INVALID_OBSERVATION`.

`ListObservationCases` returns up to ten recent cases. Use the platform Case ID
with `GetObservationCase` and `GetObservationCaseHistory`. An exact lookup
returns nil when the Case list is empty. The history method returns the Case
detail with `StateHistory` in chronological order. Read the Decision child ID
from `DecisionMetadata.ChildID` when the source supplied one. The Case summary
carries current queue and assignee Resource IDs, including an explicit clear
where recorded.

### Record work with nested Observation requests

Observation methods are available starting with Go SDK v1.5.0. They require
an Operon environment with the Client API Observation endpoints deployed.

In Console, open **M2M Clients** and configure a **Workstream** client bound
to the customer, workspace, and Workstream that will receive the events.
Enable **Observations** under **Allowed APIs**. A Participant is optional for
this credential. Enable **Transactions** as well if the integration also
submits signed transactions. Credentials without explicit grants are
Transactions-only. After changing grants, create a new SDK client with the
same credentials to obtain a fresh token.

Use `NewClient` with the Workstream client ID and secret. The defaults use the
PROD hosts. For DEV, set `BaseURL` to `https://api.dev.operon.cloud/client-api`
and `TokenURL` to `https://auth.dev.operon.cloud/oauth2/token`. The SDK takes
the Workstream ID from the token by default. The Workstream must be in
Observation mode and have capture enabled for the event being submitted.

Use `GetObservationConfiguration` for capture flags and source vocabulary.
Send a `SourceCode` where available or a `SourceName` for a value without a
code. Reuse the source case ID across `SubmitMovement`, `SubmitAssignment`,
and `SubmitDecision`. Keep each event's stable source event ID and original
time with timezone. Use a nil `ActiveTimeSeconds` for unmeasured duration and
a pointer to zero for a measured zero.

```go
config, err := client.GetObservationConfiguration(ctx)
if err != nil {
    return err
}
if config.Capabilities.Movements {
    receipt, err := client.SubmitMovement(ctx, operon.MovementRequest{
        ObservationEvent: operon.ObservationEvent{
            SourceEventID: "event-845", CaseCorrelationID: "case-123",
            OccurredAt: time.Date(2026, 12, 1, 14, 9, 0, 0, time.UTC),
        },
        State: operon.ObservationSourceValue{SourceCode: "READY_FOR_REVIEW"},
    })
    if err != nil {
        return err
    }
    current, err := client.GetObservationReceipt(ctx, receipt.ReceiptID)
    if err != nil {
        return err
    }
    fmt.Println(current.Status)
}
```

`GetObservationReceipt` reports `accepted` while publication is pending,
`published` once the event is available in the case history, and `failed`
with a `FailureCode` for a terminal processing failure. The caller controls
polling and retries. After a timeout or transient failure, resend the same
event ID, case ID, timestamp, and payload using the same M2M client. Identical
replays return the existing receipt. Changed evidence can return
`OBSERVATION_CONFLICT` (409). A missing credential grant returns
`API_CAPABILITY_REQUIRED` (403). Read the status, code, message, and optional
`RequestID` from `*operon.APIError`.

## Development and packaging

Run these commands from the `go/` directory:

```bash
go test ./...
go vet ./...
```

The module is released as `github.com/operon-cloud/operon-sdk/go` and is
licensed under MIT.
