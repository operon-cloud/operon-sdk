# Operon .NET SDK

.NET 8 client for Operon transaction, Workstream, and signature APIs.

## Installation

```bash
dotnet add package Operon.Sdk --version 1.5.0
```

## Complete quickstart

See
[Reuse one client and submit in the Console guide](https://console.operon.cloud/getting-started-guide#sdk-integration)
for the setup and lifecycle behind this example.

Set `OPERON_CLIENT_ID` and `OPERON_CLIENT_SECRET`, then put both blocks below in
the same C# top-level program.

### 1. Create one reusable client

```csharp
using System;
using System.Text.Json;
using Operon.Sdk;
using Operon.Sdk.Models;

var config = new OperonConfig(
    clientId: Environment.GetEnvironmentVariable("OPERON_CLIENT_ID")!,
    clientSecret: Environment.GetEnvironmentVariable("OPERON_CLIENT_SECRET")!
);

await using var client = new OperonClient(config);
await client.InitAsync();
```

### 2. Submit transactions with the reusable client

Use the same `client` whenever work is completed; do not construct another
`OperonClient` inside the request path.

```csharp
var workstream = await client.GetWorkstreamAsync();
var state = workstream.FindStateBySourceCode("READY_FOR_REVIEW")
    ?? throw new InvalidOperationException("state mapping not configured");

var catalog = await client.GetWorkstreamInteractionsAsync();
var interaction = catalog.FindInteractionBySourceCode("CLAIM_REVIEWED")
    ?? throw new InvalidOperationException("interaction mapping not configured");

var transaction = await client.SubmitTransactionAsync(new TransactionRequest
{
    CorrelationId = "case-123",
    InteractionId = interaction.Id,
    StateId = state.Id,
    StateLabel = state.Name,
    ActiveTimeSeconds = 37,
    PayloadBytes = JsonSerializer.SerializeToUtf8Bytes(
        new { caseId = "case-123" }
    )
});

Console.WriteLine(transaction.Id);
```

The single `await using` lifetime asynchronously disposes the client on both
success and exceptions. Omitting a Workstream ID uses the authenticated token's
Workstream context; the optional `workstreamId` arguments on the Workstream and
catalog methods are explicit overrides. The interaction fetch returns the
complete Workstream interaction catalog under the current Client API contract.

## Authentication

External integrations use Operon-issued client credentials. The SDK exchanges
them for short-lived access tokens and manages renewal. Store credentials in a
server-side secret manager; never embed them in browser or mobile code.
Create the scoped M2M client as described in
[Activate and connect](https://console.operon.cloud/getting-started-guide#activate-and-connect).

## Client lifecycle

Create one `OperonClient` per Operon credential configuration and reuse it for
the application lifetime, typically as a dependency-injection singleton. Call
`InitAsync` once during startup to surface authentication errors early. Client
operations also initialize lazily, so do not create or initialize a client for
every request or transaction. The client caches and renews access tokens
automatically. Dispose it once during application shutdown. In serverless code,
retain the client outside the handler so warm invocations can reuse it; use
separate clients for separate credential sets.

## Cookbook

The client-based recipes below assume an initialized variable named `client`.

### Resolve state and interaction code names to platform IDs

Configure and maintain these mappings using
[Source Codes in the Console guide](https://console.operon.cloud/getting-started-guide#source-codes).

Use configured `SourceCode` code names to discover the current Operon platform
IDs. States are included in the Workstream response; interactions are returned
by a separate catalog call. Refresh both when administrator-managed
configuration can change.

```csharp
var workstream = await client.GetWorkstreamAsync();
var state = workstream.FindStateBySourceCode("READY_FOR_REVIEW")
    ?? throw new InvalidOperationException("state mapping not configured");

var catalog = await client.GetWorkstreamInteractionsAsync();
var interaction = catalog.FindInteractionBySourceCode("CLAIM_REVIEWED")
    ?? throw new InvalidOperationException("interaction mapping not configured");
```

This resolves the current `StateId` and `InteractionId` platform values. A
cloned Workstream can retain code names while receiving new generated IDs, so
refresh after administrative changes and fail clearly when a mapping is absent
instead of falling back to a stale literal ID.

### Submit using platform ID values

Use this when your integration configuration already stores the current
Workstream's Operon-generated state and interaction platform IDs. Do not place
state or interaction code names in the ID fields.

```csharp
var platformStateId = "state-id-from-operon";
var platformInteractionId = "interaction-id-from-operon";

var transaction = await client.SubmitTransactionAsync(new TransactionRequest
{
    CorrelationId = "case-123",
    InteractionId = platformInteractionId,
    StateId = platformStateId,
    ActiveTimeSeconds = 37,
    PayloadBytes = """{"caseId":"case-123"}"""u8.ToArray()
});

Console.WriteLine(transaction.Id);
```

This skips code-name lookup and submits the platform ID values directly. The
integration is responsible for keeping stored IDs aligned with the intended
Workstream configuration.

### Fetch and filter Workstream states

The state catalog is part of the Workstream response; there is no separate
state-catalog request.

```csharp
var workstream = await client.GetWorkstreamAsync();
foreach (var state in workstream.ActiveStates())
{
    Console.WriteLine($"{state.Id} {state.Name}");
}
```

`ActiveStates` filters locally and preserves Workstream order. Fetch the
Workstream again when state configuration may have changed.

### Fetch and filter Workstream interactions

Use the interaction catalog when movement interactions need distinct
application handling.

```csharp
var movements = (await client.GetWorkstreamInteractionsAsync())
    .Interactions
    .Where(interaction => interaction.Type == InteractionTypes.Movement);

foreach (var movement in movements)
{
    Console.WriteLine($"{movement.Id} {movement.Name}");
}
```

`movements` contains every movement-type interaction in the fetched catalog.
Filtering is local inspection and does not establish server-side membership or
submission eligibility.

### Fetch Workstream participants

Use the participant catalog to inspect participant IDs and DIDs configured for
the authenticated Workstream.

```csharp
var participants = await client.GetWorkstreamParticipantsAsync();
foreach (var participant in participants.Participants)
{
    Console.WriteLine($"{participant.Id} {participant.Did}");
}
```

Each returned entry exposes the server-supplied participant identity data. Do
not infer or invent a participant ID or DID that is absent from the catalog.

### Generate and validate signatures

Use signature headers to authenticate the exact canonical payload bytes without
submitting a transaction.

```csharp
var payload = """{"caseId":"case-123"}"""u8.ToArray();
var headers = await client.GenerateSignatureHeadersAsync(payload);
var validation = await client.ValidateSignatureHeadersAsync(payload, headers);

Console.WriteLine(validation.Status);
```

Validation first compares the SHA-256 payload hash locally, then calls Operon's
remote signature-verification endpoint. The bytes must remain identical because
whitespace or serialization changes the hash; neither operation submits a
transaction.

## Lookup and submission behavior

`FindStateBySourceCode` and `FindInteractionBySourceCode` trim the input and
catalog values, compare case-insensitively, and return the first match. Blank or
unknown source codes return `null`. Lookup does not filter by status: active,
inactive, archived, missing, future, and absent status values remain
discoverable. Under the current Client API contract,
`GetWorkstreamInteractionsAsync` returns the complete interaction catalog at
fetch time with `HasMore` false.

Source codes are discovery metadata only and are never serialized in transaction
JSON; only resolved platform IDs are submitted. Successful lookup does not
bypass the server's membership, ownership, or eligibility authority. An
administrator can remove or replace a mapping, so refresh catalogs and fail
clearly instead of using a stale implicit fallback. Direct platform IDs remain
supported when the integration stores current values for the intended
Workstream.

For transaction submission, the SDK hashes payload bytes locally and sends only
`payloadHash` on the transaction wire. Signature validation is different: it
first compares the payload hash locally, then sends the raw payload bytes to
Operon's verification endpoint. `ActiveTimeSeconds` must be non-negative.

## API summary

- `OperonClient`, `OperonConfig`, `InitAsync`, and asynchronous disposal manage
  the authenticated client lifecycle.
- `GetWorkstreamAsync`, `GetWorkstreamInteractionsAsync`,
  `GetWorkstreamParticipantsAsync`, and the source-code lookup methods expose
  Workstream configuration.
- `SubmitTransactionAsync` submits client-authenticated transactions;
  `GenerateSignatureHeadersAsync` and `ValidateSignatureHeadersAsync` handle
  signature headers.

## Development and packaging

Run the .NET checks from the repository root:

```bash
dotnet restore operon-sdk.sln
DOTNET_ROLL_FORWARD=Major dotnet test operon-sdk.sln
DOTNET_ROLL_FORWARD=Major dotnet pack dotnet/Operon.Sdk/Operon.Sdk.csproj --configuration Release --no-restore
```

The pack command builds the NuGet package without publishing it.

Licensed under Apache-2.0.
