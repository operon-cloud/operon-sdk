# Operon Go SDK

The Go SDK submits signed Operon transactions and provides Workstream, signature,
session, PAT, and DID utilities.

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

## Authentication alternatives

### Injected token provider

Use an injected provider when your application already owns short-lived PAT
acquisition. This provider delegates acquisition to its owning component and
returns the resulting token metadata to the SDK:

```go
type ServiceTokenProvider struct {
	Acquire func(context.Context) (operon.Token, error)
}

func (p ServiceTokenProvider) Token(ctx context.Context) (operon.Token, error) {
	return p.Acquire(ctx)
}

client, err := operon.NewClient(operon.Config{
	TokenProvider: ServiceTokenProvider{Acquire: tokenService.AcquireOperonToken},
})
```

The provider owns token storage, reuse, expiry, and refresh; it can expose
`ForceRefresh(context.Context) (operon.Token, error)` when a heartbeat needs a
forced renewal. Do not mix `TokenProvider` with client ID, client secret, token
URL, scope, or audience settings. For `SubmitTransaction`, the SDK obtains one
operation token and reuses it for managed signing and creation rather than asking
the provider for another token between those requests.

### Personal access token (PAT)

Use the PAT helpers when the caller, rather than an SDK `Client`, owns the PAT:

```go
pat := os.Getenv("OPERON_PAT")
workstream, err := operon.FetchWorkstream(ctx, operon.WorkstreamDataConfig{}, pat)
```

The caller owns PAT storage, lifetime, and refresh. See [Submit using PAT
helpers](#submit-using-pat-helpers) for the full standalone recipe.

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

### Validate a session and configure heartbeat

Use explicit validation for a caller-owned PAT, and heartbeat for a long-lived
SDK client that should keep its authenticated session alive.

```go
session, err := operon.ValidateSession(ctx, operon.SessionValidationConfig{}, os.Getenv("OPERON_PAT"))
if err != nil {
	return err
}
fmt.Println(session.WorkstreamID)

heartbeatClient, err := operon.NewClient(operon.Config{
	ClientID:                 os.Getenv("OPERON_CLIENT_ID"),
	ClientSecret:             os.Getenv("OPERON_CLIENT_SECRET"),
	SessionHeartbeatInterval: 30 * time.Second,
})
if err != nil {
	return err
}
defer heartbeatClient.Close()
if err := heartbeatClient.Init(ctx); err != nil {
	return err
}
```

`ValidateSession` validates a supplied PAT once, whereas heartbeat is a
background client behavior started by `Init`; `Close` stops optional background
heartbeat work. Keep their lifecycles distinct.

### Submit using PAT helpers

Use this standalone flow when the caller owns a PAT and must sign and submit
without constructing an SDK `Client`.

```go
pat := os.Getenv("OPERON_PAT")
workstream, err := operon.FetchWorkstream(ctx, operon.WorkstreamDataConfig{}, pat)
if err != nil {
	return err
}
state := workstream.FindStateBySourceCode("READY_FOR_REVIEW")
if state == nil {
	return errors.New("state mapping not configured")
}

catalog, err := operon.FetchWorkstreamInteractions(ctx, operon.WorkstreamDataConfig{}, pat)
if err != nil {
	return err
}
configuredInteraction := catalog.FindInteractionBySourceCode("CLAIM_REVIEWED")
if configuredInteraction == nil {
	return errors.New("interaction mapping not configured")
}

participants, err := operon.FetchWorkstreamParticipants(ctx, operon.WorkstreamDataConfig{}, pat)
if err != nil {
	return err
}
if participants.HasMore {
	return errors.New("participant catalog is incomplete; cannot resolve interaction target DID")
}
targetDID := ""
for _, participant := range participants.Participants {
	if participant.ID == configuredInteraction.TargetParticipantID {
		targetDID = participant.DID
		break
	}
}
if strings.TrimSpace(targetDID) == "" {
	return errors.New("interaction target DID not configured")
}

payload := []byte(`{"caseId":"case-123"}`)
digest := sha256.Sum256(payload)
payloadHash := base64.RawURLEncoding.EncodeToString(digest[:])
signature, err := operon.SignHashWithPAT(ctx, operon.ClientAPIConfig{}, pat, payloadHash, operon.AlgorithmEd25519)
if err != nil {
	return err
}

activeSeconds := 37
transaction, err := operon.SubmitTransactionWithPAT(ctx, operon.ClientAPIConfig{}, pat, operon.TransactionRequest{
	CorrelationID:     "case-123",
	InteractionID:     configuredInteraction.ID,
	TargetDID:         targetDID,
	StateID:           state.ID,
	StateLabel:        state.Name,
	ActiveTimeSeconds: &activeSeconds,
	Signature:         signature,
	Payload:           payload,
})
if err != nil {
	return err
}
fmt.Println(transaction.ID)
```

This resolves current configuration, creates an unpadded base64url SHA-256 hash,
signs it with the PAT, and submits the signed transaction. The target DID is
required for submission, so resolve it from the interaction's target participant
instead of inventing one.

## Lookup and submission behavior

`FindStateBySourceCode` and `FindInteractionBySourceCode` trim the input and
configured model (catalog) values, compare case-insensitively, and return the
first catalog match.
Blank or unknown codes return `nil`. Lookup does not filter by status: active,
inactive, archived, missing, and future status values remain discoverable.

Under the current Client API contract, `GetWorkstreamInteractions` and
`FetchWorkstreamInteractions` return the complete interaction catalog at fetch
time with `HasMore` set to `false`.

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
- `ValidateSession` validates a PAT; `SessionHeartbeatInterval` enables managed
  client heartbeat after `Init`.
- `FetchWorkstream`, `FetchWorkstreamInteractions`, `FetchWorkstreamParticipants`,
  `SignHashWithPAT`, and `SubmitTransactionWithPAT` are caller-owned PAT helpers.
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
