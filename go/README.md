# Operon Go SDK

Go client for Operon transaction, Workstream, signature, and session APIs.

## Installation

```bash
go get github.com/operon-cloud/operon-sdk/go@v1.5.0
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

`operon.WorkstreamInteraction.SourceCode` exposes interaction configuration;
resolve it with `WorkstreamInteractionsResponse.FindInteractionBySourceCode`.
Resolve state and interaction codes from their catalogs, then submit the
resolved IDs:

```go
workstream, err := client.GetWorkstream(ctx)
if err != nil {
	log.Fatal(err)
}
state := workstream.FindStateBySourceCode("READY_FOR_REVIEW")
if state == nil {
	log.Fatal("state mapping not configured")
}

catalog, err := client.GetWorkstreamInteractions(ctx)
if err != nil {
	log.Fatal(err)
}
interaction := catalog.FindInteractionBySourceCode("CLAIM_REVIEWED")
if interaction == nil {
	log.Fatal("interaction mapping not configured")
}

activeSeconds := 37
_, err = client.SubmitTransaction(ctx, operon.TransactionRequest{
	CorrelationID:     "case-123",
	InteractionID:     interaction.ID,
	StateID:           state.ID,
	StateLabel:        state.Name,
	ActiveTimeSeconds: &activeSeconds,
	Payload:           []byte(`{"caseId":"case-123"}`),
})
if err != nil {
	log.Fatal(err)
}

for _, catalogInteraction := range catalog.Interactions {
	if catalogInteraction.Type == operon.InteractionTypeMovement {
		// Apply movement-specific application behavior.
	}
}
```

State `sourceCode` resolves to `stateId`; interaction `sourceCode` resolves to
`interactionId`. Neither source code belongs in transaction JSON. The SDK
hashes `Payload` locally with SHA-256 and sends only `payloadHash`; raw payload
bytes remain in the caller process. Negative active time is rejected locally.
Successful helper lookup can still be rejected by Client API for status or
membership reasons.

The helper searches the complete interaction catalog returned by the fetch at
that point in time, without filtering by status. Cloned Workstreams preserve
configured source codes but receive new interaction IDs.

Direct interaction-ID integration remains supported. The lookup does not
cache IDs; callers choose when to fetch or refresh the catalog. Interaction
source codes are intended to be stable integration configuration, but an
administrator changing or clearing one can break code-based resolution.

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
