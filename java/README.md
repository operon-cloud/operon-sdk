# Operon Java SDK

Java 17+ client for Operon transaction, Workstream, signature, and session APIs.

## Installation

Maven:

```xml
<dependency>
  <groupId>cloud.operon</groupId>
  <artifactId>operon-sdk</artifactId>
  <version>1.5.0</version>
</dependency>
```

Gradle:

```kotlin
implementation("cloud.operon:operon-sdk:1.5.0")
```

## Client Credentials

```java
import cloud.operon.sdk.Config;
import cloud.operon.sdk.OperonClient;

Config config = Config.builder()
    .clientId(System.getenv("OPERON_CLIENT_ID"))
    .clientSecret(System.getenv("OPERON_CLIENT_SECRET"))
    .build();

try (OperonClient client = new OperonClient(config)) {
    client.init();
}
```

## Injected Provider

```java
import cloud.operon.sdk.Config;
import cloud.operon.sdk.OperonClient;
import cloud.operon.sdk.auth.Token;
import cloud.operon.sdk.auth.TokenProvider;

TokenProvider provider = new TokenProvider() {
    @Override
    public Token token() {
        return tokenService.getScopedToken();
    }

    @Override
    public Token forceRefresh() {
        return tokenService.refreshScopedToken();
    }
};

OperonClient client = new OperonClient(
    Config.builder().tokenProvider(provider).build()
);
```

Provider mode cannot include client ID, client secret, token URL, scope, or
audience settings. Providers own token caching and refresh; overriding
`forceRefresh()` is optional. For each `submitTransaction` call, the SDK enriches
interaction metadata, selects one operation token, and reuses it for managed
signing and transaction creation.

## State And Transaction Data

```java
import cloud.operon.sdk.InteractionTypes;
import cloud.operon.sdk.TransactionRequest;

var workstream = client.getWorkstream();
var state = workstream.findStateBySourceCode("READY_FOR_REVIEW")
    .orElseThrow(() -> new IllegalStateException("state mapping not configured"));

var catalog = client.getWorkstreamInteractions();
var interaction = catalog.findInteractionBySourceCode("CLAIM_REVIEWED")
    .orElseThrow(() ->
        new IllegalStateException("interaction mapping not configured"));

var transaction = client.submitTransaction(
    TransactionRequest.builder()
        .correlationId("case-123")
        .interactionId(interaction.id())
        .stateId(state.id())
        .stateLabel(state.name())
        .activeTimeSeconds(37)
        .payload("{\"caseId\":\"case-123\"}")
        .build()
);

var movements = catalog.interactions().stream()
    .filter(catalogInteraction ->
        InteractionTypes.MOVEMENT.equals(catalogInteraction.type()))
    .toList();
```

`WorkstreamInteraction.sourceCode()` exposes interaction configuration; resolve
it with `WorkstreamInteractionsResponse.findInteractionBySourceCode`. State
`sourceCode` resolves to `stateId`; interaction `sourceCode` resolves to
`interactionId`. Neither source code belongs in transaction JSON. Active time
must be non-negative. Payload bytes are hashed locally with SHA-256, and only
`payloadHash` is sent over the transaction wire. Successful helper lookup can
still be rejected by Client API for status or membership reasons.

The helper searches the complete interaction catalog returned by the fetch at
that point in time, without filtering by status. Cloned Workstreams preserve
configured source codes but receive new interaction IDs.

Direct interaction-ID integration remains supported. The lookup does not
cache IDs; callers choose when to fetch or refresh the catalog. Interaction
source codes are intended to be stable integration configuration, but an
administrator changing or clearing one can break code-based resolution.

## Additional APIs

- `getWorkstreamInteractions` and `getWorkstreamParticipants`
- `generateSignatureHeaders` and `validateSignatureHeaders`
- `PatHelpers` signing, submission, validation, and Workstream methods
- `SessionValidator.validateSession` and optional heartbeat configuration

## Development

```bash
cd java
mvn clean test
mvn -DskipTests package
```

The `release` Maven profile attaches source and Javadoc jars, signs artifacts,
and publishes through the Central Portal. It is not active during ordinary
test/package commands and requires release-environment credentials.

Licensed under Apache-2.0.
