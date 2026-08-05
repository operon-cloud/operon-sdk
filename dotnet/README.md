# Operon .NET SDK

.NET 8 client for Operon transaction, Workstream, signature, and session APIs.

## Installation

```bash
dotnet add package Operon.Sdk --version 1.4.2
```

## Client Credentials

```csharp
using Operon.Sdk;

var config = new OperonConfig(
    clientId: Environment.GetEnvironmentVariable("OPERON_CLIENT_ID")!,
    clientSecret: Environment.GetEnvironmentVariable("OPERON_CLIENT_SECRET")!
);

await using var client = new OperonClient(config);
await client.InitAsync();
```

## Injected Provider

```csharp
using Operon.Sdk;
using Operon.Sdk.Auth;
using Operon.Sdk.Models;

var client = new OperonClient(
    new OperonConfig(tokenProvider: new ServiceTokenProvider())
);

sealed class ServiceTokenProvider : ITokenProvider, IRefreshableTokenProvider
{
    public async Task<AccessToken> GetTokenAsync(CancellationToken cancellationToken)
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

    public async Task<AccessToken> ForceRefreshAsync(CancellationToken cancellationToken)
    {
        var token = await TokenService.RefreshScopedTokenAsync(cancellationToken);
        return new AccessToken { Value = token.Value, ExpiresAt = token.ExpiresAt };
    }
}
```

Provider mode cannot include client ID, client secret, token URI, scope, or
audience settings. Providers own token caching and refresh;
`IRefreshableTokenProvider` is optional. For each `SubmitTransactionAsync` call,
the SDK enriches interaction metadata, selects one operation token, and reuses
it for managed signing and transaction creation.

## State And Transaction Data

```csharp
using Operon.Sdk.Models;
using System.Text.Json;

var workstream = await client.GetWorkstreamAsync();
var state = workstream.FindStateBySourceCode("READY_FOR_REVIEW")
    ?? throw new InvalidOperationException("state mapping not configured");

var transaction = await client.SubmitTransactionAsync(new TransactionRequest
{
    CorrelationId = "case-123",
    InteractionId = "int-review",
    StateId = state.Id,
    StateLabel = state.Name,
    ActiveTimeSeconds = 37,
    PayloadBytes = JsonSerializer.SerializeToUtf8Bytes(new { caseId = "case-123" })
});

var catalog = await client.GetWorkstreamInteractionsAsync();
var movements = catalog.Interactions.Where(
    interaction => interaction.Type == InteractionTypes.Movement
);
```

`sourceCode` belongs to Workstream configuration; submit the resolved `StateId`,
not the source code. Active time must be non-negative. Payload bytes are hashed
locally with SHA-256, and only `payloadHash` is sent over the transaction wire.
Movement is an interaction type; route endpoint fields are not part of the shared
SDK model.

## Additional APIs

- `GetWorkstreamInteractionsAsync` and `GetWorkstreamParticipantsAsync`
- Signature generation and validation methods on `OperonClient`
- `PatHelpers` signing, submission, validation, and Workstream methods
- `SessionValidator.ValidateSessionAsync` and optional heartbeat configuration

## Development

```bash
dotnet restore operon-sdk.sln
DOTNET_ROLL_FORWARD=Major dotnet test operon-sdk.sln
DOTNET_ROLL_FORWARD=Major dotnet pack dotnet/Operon.Sdk/Operon.Sdk.csproj --configuration Release
```

Licensed under Apache-2.0.
