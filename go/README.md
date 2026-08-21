# Operon Go SDK

The Go SDK submits signed Operon transactions and provides Workstream, signature,
and DID utilities.

## Installation

```bash
go get github.com/operon-cloud/operon-sdk/go@v1.5.0
```

## Complete quickstart

Set `OPERON_CLIENT_ID` and `OPERON_CLIENT_SECRET`, then run this program. Omitting
the optional Workstream ID argument makes the SDK use the authenticated token's
Workstream context; passing one explicitly overrides that context.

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
	if err := run(context.Background()); err != nil {
		panic(err)
	}
}

func run(ctx context.Context) error {
	client, err := operon.NewClient(operon.Config{
		ClientID:     os.Getenv("OPERON_CLIENT_ID"),
		ClientSecret: os.Getenv("OPERON_CLIENT_SECRET"),
	})
	if err != nil {
		return err
	}
	defer client.Close()

	if err := client.Init(ctx); err != nil {
		return err
	}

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

## Authentication

External integrations use Operon-issued client credentials. The SDK exchanges
them for short-lived access tokens and manages renewal. Store credentials in a
server-side secret manager; never embed them in browser or mobile code.

## Cookbook

### Refresh catalogs and resolve source codes

Use this when administrators configure source-code mappings and your application
must discover the current IDs before submitting.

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

This produces the current state and interaction IDs for the configured codes.
Cloned Workstreams can retain source codes while receiving different IDs; fetch
freshly after administrative changes and fail clearly when a mapping is absent—do
not fall back implicitly to stale IDs.

### Submit with known IDs

Use this when your application owns authoritative state and interaction IDs and
does not need source-code discovery for this submission.

```go
knownStateID := "state-owned-by-my-application"
knownInteractionID := "interaction-owned-by-my-application"
activeSeconds := 37

transaction, err := client.SubmitTransaction(ctx, operon.TransactionRequest{
	CorrelationID:     "case-123",
	InteractionID:     knownInteractionID,
	StateID:           knownStateID,
	ActiveTimeSeconds: &activeSeconds,
	Payload:           []byte(`{"caseId":"case-123"}`),
})
if err != nil {
	return err
}
fmt.Println(transaction.ID)
```

This submits the application-owned IDs directly. Direct IDs remain supported and
are not deprecated; use them only when their lifecycle is authoritative in your
application.

### Fetch and filter movement interactions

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
Direct IDs remain valid when they are application-owned.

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
