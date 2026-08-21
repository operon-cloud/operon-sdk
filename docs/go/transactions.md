# Submit A Transaction With The Go SDK

## Install

```bash
go get github.com/operon-cloud/operon-sdk/go@v1.5.0
```

## Choose One Auth Mode

Client credentials use the SDK-managed client:

```go
client, err := operon.NewClient(operon.Config{
	ClientID:     os.Getenv("OPERON_CLIENT_ID"),
	ClientSecret: os.Getenv("OPERON_CLIENT_SECRET"),
})
if err != nil {
	return err
}
defer client.Close()
```

An injected provider is for applications that own short-lived PAT acquisition:

```go
type TokenSource struct {
	Acquire func(context.Context) (operon.Token, error)
}

func (s TokenSource) Token(ctx context.Context) (operon.Token, error) {
	return s.Acquire(ctx)
}

client, err := operon.NewClient(operon.Config{
	TokenProvider: TokenSource{Acquire: tokenService.AcquireOperonToken},
})
```

Provider implementations own caching and refresh. Provider mode cannot be mixed
with client ID, client secret, token URL, scope, or audience settings. The SDK
reuses one operation token for managed signing and transaction creation. PAT
helpers are also available when the caller owns `OPERON_PAT`; see the Go
[cookbook](../../go/README.md#submit-using-pat-helpers).

## Resolve Current Configuration

Fetch both catalogs and resolve the canonical source codes before building the
transaction. An omitted Workstream ID uses the authenticated token's Workstream
context; the optional argument is an explicit override.

```go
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

catalog, err := client.GetWorkstreamInteractions(ctx)
if err != nil {
	return err
}
interaction := catalog.FindInteractionBySourceCode("CLAIM_REVIEWED")
if interaction == nil {
	return errors.New("interaction mapping not configured")
}
```

The helper lookups trim input and configured model values, compare
case-insensitively, and return the first match. They return `nil` for blank or
unknown codes and do not filter catalog results by state or interaction status.
Refresh after administrative mapping changes and fail explicitly instead of using
a stale ID. Under the current Client API contract,
`GetWorkstreamInteractions` and `FetchWorkstreamInteractions` return the
complete interaction catalog at fetch time with `HasMore` set to `false`.

## Build And Submit

```go
activeSeconds := 37
request := operon.TransactionRequest{
	CorrelationID:     "case-123",
	InteractionID:     interaction.ID,
	StateID:           state.ID,
	StateLabel:        state.Name,
	ActiveTimeSeconds: &activeSeconds,
	Payload:           []byte(`{"caseId":"case-123"}`),
}

transaction, err := client.SubmitTransaction(ctx, request)
if err != nil {
	return err
}
fmt.Println(transaction.ID)
```

Source codes are discovery metadata, not transaction fields: submit only the
resolved IDs. Direct state and interaction IDs remain a clearly supported
alternative when they are application-owned. A successful source-code lookup
does not override server authority; membership, ownership, or eligibility can
still reject a submission.

The SDK computes SHA-256 over `Payload` locally and sends only `payloadHash` on
the wire. Raw payload bytes remain in the caller process. `ActiveTimeSeconds`
records observed active handling time and must not be negative.

### Direct-ID alternative

When your application owns the configured values authoritatively, submit them
directly instead of performing source-code discovery:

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

Closing stops optional background heartbeat work.
