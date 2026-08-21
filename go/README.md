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

## Development and packaging

Run these commands from the `go/` directory:

```bash
go test ./...
go vet ./...
```

The module is released as `github.com/operon-cloud/operon-sdk/go` and is
licensed under Apache-2.0.
