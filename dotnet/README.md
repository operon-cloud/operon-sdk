# Operon .NET SDK

.NET 8 client for Operon transaction, Workstream, signature, and session APIs.

## Installation

```bash
dotnet add package Operon.Sdk --version 1.5.0
```

## Complete quickstart

Set `OPERON_CLIENT_ID` and `OPERON_CLIENT_SECRET`, then use this complete C#
top-level program to resolve source codes and submit one transaction:

```csharp
using System.Text.Json;
using Operon.Sdk;
using Operon.Sdk.Models;

var config = new OperonConfig(
    clientId: Environment.GetEnvironmentVariable("OPERON_CLIENT_ID")!,
    clientSecret: Environment.GetEnvironmentVariable("OPERON_CLIENT_SECRET")!
);

await using var client = new OperonClient(config);
await client.InitAsync();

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

## Authentication alternatives

### Injected token provider

Use an injected provider when your application already obtains scoped access
tokens and owns their lifecycle:

```csharp
using Operon.Sdk;
using Operon.Sdk.Auth;
using Operon.Sdk.Models;

var client = new OperonClient(
    new OperonConfig(tokenProvider: new ServiceTokenProvider())
);

sealed class ServiceTokenProvider : ITokenProvider, IRefreshableTokenProvider
{
    public async Task<AccessToken> GetTokenAsync(
        CancellationToken cancellationToken)
    {
        var token = await TokenService.GetScopedTokenAsync(cancellationToken);
        return new AccessToken
        {
            Value = token.Value,
            ExpiresAt = token.ExpiresAt,
            ParticipantDid = token.ParticipantDid,
            WorkstreamId = token.WorkstreamId
        };
    }

    public async Task<AccessToken> ForceRefreshAsync(
        CancellationToken cancellationToken)
    {
        var token = await TokenService.RefreshScopedTokenAsync(cancellationToken);
        return new AccessToken
        {
            Value = token.Value,
            ExpiresAt = token.ExpiresAt,
            ParticipantDid = token.ParticipantDid,
            WorkstreamId = token.WorkstreamId
        };
    }
}
```

The caller owns token acquisition, caching, expiry, and refresh; the SDK uses
the returned token for the same operations as the quickstart.
`IRefreshableTokenProvider` is optional. Provider mode cannot include client ID,
client secret, token URI, scope, or audience settings. For each
`SubmitTransactionAsync` operation, the SDK selects one operation token and
reuses it for managed signing and transaction creation.

### Personal access token (PAT)

Use the PAT helpers for standalone metadata and catalog access without
constructing an `OperonClient`:

```csharp
var pat = Environment.GetEnvironmentVariable("OPERON_PAT")!;
var workstream = await PatHelpers.FetchWorkstreamAsync(
    new WorkstreamDataConfig(),
    pat
);
```

The caller owns PAT storage, lifetime, and refresh. Treat the PAT as a secret;
this helper shape does not imply that a long-lived PAT is the only or preferred
production authentication mode. See [the standalone PAT submission
recipe](#submit-using-pat-helpers) for the full fetch, resolve, sign, and submit
flow.

## Cookbook

The client-based recipes below assume an initialized variable named `client`.

### Refresh catalogs and resolve source codes

Use fresh Workstream and interaction catalogs when administrator-managed
source-code configuration can change.

```csharp
var workstream = await client.GetWorkstreamAsync();
var state = workstream.FindStateBySourceCode("READY_FOR_REVIEW")
    ?? throw new InvalidOperationException("state mapping not configured");

var catalog = await client.GetWorkstreamInteractionsAsync();
var interaction = catalog.FindInteractionBySourceCode("CLAIM_REVIEWED")
    ?? throw new InvalidOperationException("interaction mapping not configured");
```

This resolves the current platform state and interaction IDs from the complete
fetched interaction catalog. A cloned Workstream can retain source codes while
receiving new generated IDs, so refresh after administrative changes and fail
clearly when a mapping is absent instead of falling back to a stale literal ID.

### Submit with known IDs

Use direct IDs when your application already owns authoritative state and
interaction IDs.

```csharp
var knownStateId = "state-owned-by-my-application";
var knownInteractionId = "interaction-owned-by-my-application";

var transaction = await client.SubmitTransactionAsync(new TransactionRequest
{
    CorrelationId = "case-123",
    InteractionId = knownInteractionId,
    StateId = knownStateId,
    ActiveTimeSeconds = 37,
    PayloadBytes = """{"caseId":"case-123"}"""u8.ToArray()
});

Console.WriteLine(transaction.Id);
```

This submits the application-owned IDs directly. Direct-ID submission remains
supported; the caller is responsible for keeping those IDs aligned with the
intended Workstream configuration.

### Fetch and filter movement interactions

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

### Validate a session and configure heartbeat

Use one-time PAT session validation separately from heartbeat configuration for
a long-lived client.

```csharp
var session = await SessionValidator.ValidateSessionAsync(
    new SessionValidationConfig(),
    Environment.GetEnvironmentVariable("OPERON_PAT")!
);
Console.WriteLine(session.WorkstreamId);

var heartbeatConfig = new OperonConfig(
    clientId: Environment.GetEnvironmentVariable("OPERON_CLIENT_ID")!,
    clientSecret: Environment.GetEnvironmentVariable("OPERON_CLIENT_SECRET")!,
    sessionHeartbeatInterval: TimeSpan.FromSeconds(30)
);

await using var heartbeatClient = new OperonClient(heartbeatConfig);
await heartbeatClient.InitAsync();
```

`ValidateSessionAsync` checks the supplied PAT's session state once. A positive
`sessionHeartbeatInterval` starts ongoing heartbeat work during `InitAsync`, and
the client's implemented asynchronous disposal stops that heartbeat loop.

### Submit using PAT helpers

Use this standalone flow when a caller-owned PAT authenticates Workstream
discovery, signing, and submission.

```csharp
using System.Security.Cryptography;
using Operon.Sdk;
using Operon.Sdk.Models;

var pat = Environment.GetEnvironmentVariable("OPERON_PAT")!;
var workstreamConfig = new WorkstreamDataConfig();
var clientApiConfig = new ClientApiConfig();

var workstream = await PatHelpers.FetchWorkstreamAsync(workstreamConfig, pat);
var state = workstream.FindStateBySourceCode("READY_FOR_REVIEW")
    ?? throw new InvalidOperationException("state mapping not configured");

var catalog = await PatHelpers.FetchWorkstreamInteractionsAsync(
    workstreamConfig,
    pat
);
var interaction = catalog.FindInteractionBySourceCode("CLAIM_REVIEWED")
    ?? throw new InvalidOperationException("interaction mapping not configured");
if (string.IsNullOrWhiteSpace(interaction.TargetParticipantId))
{
    throw new InvalidOperationException(
        "interaction target participant is not configured"
    );
}

var participants = await PatHelpers.FetchWorkstreamParticipantsAsync(
    workstreamConfig,
    pat
);
if (participants.HasMore)
{
    throw new InvalidOperationException(
        "participant catalog is incomplete; cannot resolve interaction target DID"
    );
}

var targetParticipant = participants.Participants.FirstOrDefault(
    participant => participant.Id == interaction.TargetParticipantId
);
if (targetParticipant is null || string.IsNullOrWhiteSpace(targetParticipant.Did))
{
    throw new InvalidOperationException(
        "interaction target participant DID is not configured"
    );
}

var payload = """{"caseId":"case-123"}"""u8.ToArray();
var digest = SHA256.HashData(payload);
var payloadHash = Convert.ToBase64String(digest)
    .TrimEnd('=')
    .Replace('+', '-')
    .Replace('/', '_');
var signature = await PatHelpers.SignHashWithPatAsync(
    clientApiConfig,
    pat,
    payloadHash,
    "EdDSA"
);

var transaction = await PatHelpers.SubmitTransactionWithPatAsync(
    clientApiConfig,
    pat,
    new TransactionRequest
    {
        CorrelationId = "case-123",
        InteractionId = interaction.Id,
        TargetDid = targetParticipant.Did,
        StateId = state.Id,
        StateLabel = state.Name,
        ActiveTimeSeconds = 37,
        PayloadBytes = payload,
        Signature = signature
    }
);

Console.WriteLine(transaction.Id);
```

This resolves both source codes, resolves `TargetParticipantId` through the
participant catalog, creates an unpadded base64url SHA-256 hash, and submits the
signed transaction. The `participants.HasMore` check intentionally fails before
participant lookup so an incomplete catalog cannot produce a false no-match;
the recipe never invents `TargetDid`.

## Lookup and submission behavior

`FindStateBySourceCode` and `FindInteractionBySourceCode` trim the input and
catalog values, compare case-insensitively, and return the first match. Blank or
unknown source codes return `null`. Lookup does not filter by status: active,
inactive, archived, missing, future, and absent status values remain
discoverable. Under the
current Client API contract, `GetWorkstreamInteractionsAsync` and
`FetchWorkstreamInteractionsAsync` return the complete interaction catalog at
fetch time with `HasMore` false.

Source codes are discovery metadata only and are never serialized in transaction
JSON; only resolved platform IDs are submitted. Successful lookup does not
bypass the server's membership, ownership, or eligibility authority. An
administrator can remove or replace a mapping, so refresh catalogs and fail
clearly instead of using a stale implicit fallback. Direct IDs remain supported
when they are authoritative.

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
- `ITokenProvider` and optional `IRefreshableTokenProvider` support caller-owned
  token acquisition.
- `SessionValidator.ValidateSessionAsync` validates PAT sessions, while
  `sessionHeartbeatInterval` configures managed client heartbeat.
- `PatHelpers` exposes `FetchWorkstreamAsync`,
  `FetchWorkstreamInteractionsAsync`, `FetchWorkstreamParticipantsAsync`,
  `SignHashWithPatAsync`, `ValidateSignatureWithPatAsync`, and
  `SubmitTransactionWithPatAsync`.

## Development and packaging

Run the .NET checks from the repository root:

```bash
dotnet restore operon-sdk.sln
DOTNET_ROLL_FORWARD=Major dotnet test operon-sdk.sln
DOTNET_ROLL_FORWARD=Major dotnet pack dotnet/Operon.Sdk/Operon.Sdk.csproj --configuration Release --no-restore
```

The pack command builds the NuGet package without publishing it.

Licensed under Apache-2.0.
