# Operon Go SDK

Go client for Operon transaction, Workstream, signature, and session APIs.

## Installation

```bash
go get github.com/operon-cloud/operon-sdk/go@v1.4.2
```

## Client Credentials

```go
package main

import (
	"context"
	"log"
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
		log.Fatal(err)
	}
	defer client.Close()

	if err := client.Init(ctx); err != nil {
		log.Fatal(err)
	}
}
```

## Injected Provider

Use a provider when another component owns short-lived PAT acquisition:

```go
type ServiceTokenProvider struct{}

func (p *ServiceTokenProvider) Token(ctx context.Context) (operon.Token, error) {
	pat, expiresAt, err := mintScopedPAT(ctx)
	if err != nil {
		return operon.Token{}, err
	}
	return operon.Token{
		AccessToken:    pat,
		ExpiresAt:      expiresAt,
		ParticipantDID: "did:operon:participant:123",
		WorkstreamID:   "wstr-123",
	}, nil
}

client, err := operon.NewClient(operon.Config{
	TokenProvider: &ServiceTokenProvider{},
})
```

Do not combine `TokenProvider` with client ID, client secret, token URL, scope,
or audience settings. The provider owns token caching and refresh. It may also
implement `ForceRefresh(context.Context)` for heartbeat recovery, but that method
is not required by `operon.TokenProvider`.

For `SubmitTransaction`, the SDK completes interaction enrichment, selects one
operation token, and reuses that token for managed signing and transaction
creation. It does not call the provider again between those two requests.

## State And Transaction Data

Resolve external state codes from the Workstream catalog, then submit the
resolved state ID:

```go
workstream, err := client.GetWorkstream(ctx)
if err != nil {
	log.Fatal(err)
}
state := workstream.FindStateBySourceCode("READY_FOR_REVIEW")
if state == nil {
	log.Fatal("state mapping not configured")
}

activeSeconds := 37
_, err = client.SubmitTransaction(ctx, operon.TransactionRequest{
	CorrelationID:    "case-123",
	InteractionID:    "int-review",
	StateID:          state.ID,
	StateLabel:       state.Name,
	ActiveTimeSeconds: &activeSeconds,
	Payload:          []byte(`{"caseId":"case-123"}`),
})
if err != nil {
	log.Fatal(err)
}
```

`sourceCode` is Workstream configuration, not transaction data. The SDK hashes
`Payload` locally with SHA-256 and sends only `payloadHash`; raw payload bytes
remain in the caller process. Negative active time is rejected locally.

Interaction catalogs use `operon.InteractionTypeMovement` for movement events:

```go
if interaction.Type == operon.InteractionTypeMovement {
	// Apply movement-specific application behavior.
}
```

## Additional APIs

- `GetWorkstreamInteractions` and `GetWorkstreamParticipants`
- `GenerateSignatureHeaders` and `ValidateSignatureHeaders`
- PAT helpers including `SignHashWithPAT` and `SubmitTransactionWithPAT`
- Optional session heartbeat through `SessionHeartbeatInterval`
- PAT-free DID resolution and JWS verification in `dids`

See [Submit a Transaction](../docs/go/transactions.md) for a complete submission
flow.

## Development

```bash
go test ./...
go vet ./...
```

Licensed under Apache-2.0.
