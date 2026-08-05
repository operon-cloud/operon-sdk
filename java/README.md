# Operon Java SDK

Java 17+ client for Operon transaction, Workstream, signature, and session APIs.

## Installation

Maven:

```xml
<dependency>
  <groupId>cloud.operon</groupId>
  <artifactId>operon-sdk</artifactId>
  <version>1.4.2</version>
</dependency>
```

Gradle:

```kotlin
implementation("cloud.operon:operon-sdk:1.4.2")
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

var transaction = client.submitTransaction(
    TransactionRequest.builder()
        .correlationId("case-123")
        .interactionId("int-review")
        .stateId(state.id())
        .stateLabel(state.name())
        .activeTimeSeconds(37)
        .payload("{\"caseId\":\"case-123\"}")
        .build()
);

var movements = client.getWorkstreamInteractions().interactions().stream()
    .filter(interaction -> InteractionTypes.MOVEMENT.equals(interaction.type()))
    .toList();
```

`sourceCode` belongs to Workstream configuration; submit the resolved `stateId`,
not the source code. Active time must be non-negative. Payload bytes are hashed
locally with SHA-256, and only `payloadHash` is sent over the transaction wire.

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
