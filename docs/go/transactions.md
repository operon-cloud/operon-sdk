# Submit A Transaction With The Go SDK

## Install

```bash
go get github.com/operon-cloud/operon-sdk/go@v1.4.2
```

## Choose One Auth Mode

Client credentials:

```go
client, err := operon.NewClient(operon.Config{
	ClientID:     os.Getenv("OPERON_CLIENT_ID"),
	ClientSecret: os.Getenv("OPERON_CLIENT_SECRET"),
})
```

Injected provider:

```go
type TokenSource struct{}

func (s *TokenSource) Token(ctx context.Context) (operon.Token, error) {
	pat, expiry, err := acquirePAT(ctx)
	if err != nil {
		return operon.Token{}, err
	}
	return operon.Token{AccessToken: pat, ExpiresAt: expiry}, nil
}

client, err := operon.NewClient(operon.Config{
	TokenProvider: &TokenSource{},
})
```

Provider implementations own caching and refresh. Provider mode cannot be mixed
with client-credential settings. The SDK normalizes explicit token metadata and
uses JWT claims as fallback when available.

## Resolve State Configuration

`sourceCode` maps an upstream status to a Workstream state. Resolve it before
creating the transaction:

```go
workstream, err := client.GetWorkstream(ctx)
if err != nil {
	return err
}
state := workstream.FindStateBySourceCode(upstreamStatus)
if state == nil {
	return fmt.Errorf("no Workstream state for %q", upstreamStatus)
}
```

Other helpers are `FindState`, `FindStateByName`, `DefaultState`, and
`ActiveStates`.

## Build And Submit

```go
activeSeconds := 24
request := operon.TransactionRequest{
	CorrelationID:    "case-123",
	InteractionID:    "int-touch",
	StateID:          state.ID,
	StateLabel:       state.Name,
	ActiveTimeSeconds: &activeSeconds,
	Payload:          []byte(`{"caseId":"case-123","status":"review"}`),
}

_, err = client.SubmitTransaction(ctx, request)
if err != nil {
	return err
}
```

Do not put the upstream source code on the transaction. Submit the resolved
`StateID` and optional `StateLabel`. `ActiveTimeSeconds` records observed active
handling time and must not be negative.

The SDK computes SHA-256 over `Payload` and sends only `payloadHash`. During a
submission it enriches interaction metadata first, then selects one operation
token and uses it for both managed signing and transaction creation. Managed
signing requires the current operation token to carry a participant DID.

Use `operon.InteractionTypeMovement` when branching on movement interactions:

```go
if interaction.Type == operon.InteractionTypeMovement {
	// Handle a movement interaction.
}
```

## Close The Client

```go
defer client.Close()
```

Closing stops the optional heartbeat and clears SDK-owned auth state.
