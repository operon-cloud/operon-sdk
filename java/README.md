# Operon Java SDK

Java 17+ client for Operon transaction, Workstream, and signature APIs.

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

## Complete quickstart

Set `OPERON_CLIENT_ID` and `OPERON_CLIENT_SECRET`, save this as
`SubmitClaimReview.java`, and run it with the SDK on the classpath.

```java
import cloud.operon.sdk.Config;
import cloud.operon.sdk.OperonClient;
import cloud.operon.sdk.TransactionRequest;

public final class SubmitClaimReview {
    private SubmitClaimReview() {
    }

    public static void main(String[] args) throws Exception {
        Config config = Config.builder()
            .clientId(System.getenv("OPERON_CLIENT_ID"))
            .clientSecret(System.getenv("OPERON_CLIENT_SECRET"))
            .build();

        try (OperonClient client = new OperonClient(config)) {
            client.init();

            var workstream = client.getWorkstream();
            var state = workstream.findStateBySourceCode("READY_FOR_REVIEW")
                .orElseThrow(() ->
                    new IllegalStateException("state mapping not configured"));

            var interactions = client.getWorkstreamInteractions();
            var interaction = interactions
                .findInteractionBySourceCode("CLAIM_REVIEWED")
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

            System.out.println(transaction.id());
        }
    }
}
```

The one try-with-resources scope covers initialization through submission and
calls `close()` on both success and error paths. Omitting a Workstream ID uses
the authenticated token's Workstream context; passing an ID to
`getWorkstream`, the catalog methods, or the request is an explicit override.

## Authentication

External integrations use Operon-issued client credentials. The SDK exchanges
them for short-lived access tokens and manages renewal. Store credentials in a
server-side secret manager; never embed them in browser or mobile code.

## Cookbook

The client-based recipes assume an initialized `client` from the quickstart.

### Refresh catalogs and resolve source codes

Use this when Workstream configuration may have changed and the application
needs the current platform IDs.

```java
var workstream = client.getWorkstream();
var state = workstream.findStateBySourceCode("READY_FOR_REVIEW")
    .orElseThrow(() ->
        new IllegalStateException("state mapping not configured"));

var interactions = client.getWorkstreamInteractions();
var interaction = interactions.findInteractionBySourceCode("CLAIM_REVIEWED")
    .orElseThrow(() ->
        new IllegalStateException("interaction mapping not configured"));
```

The result is the current state ID and interaction ID for submission. Source
codes make the configuration clone-safe because a cloned Workstream can retain
them while receiving new generated IDs. Refresh after administrative changes
and fail clearly when a mapping is missing instead of falling back to a stale
ID.

### Submit with known IDs

Use this when the application already owns authoritative state and interaction
IDs.

```java
String knownStateId = "state-owned-by-my-application";
String knownInteractionId = "interaction-owned-by-my-application";

var transaction = client.submitTransaction(
    TransactionRequest.builder()
        .correlationId("case-123")
        .interactionId(knownInteractionId)
        .stateId(knownStateId)
        .activeTimeSeconds(37)
        .payload("{\"caseId\":\"case-123\"}")
        .build()
);
System.out.println(transaction.id());
```

This submits the application-owned IDs directly. Direct-ID submission remains
supported and is not deprecated; the caller owns the lifecycle of those IDs.

### Fetch and filter movement interactions

Use this when movement interactions need different application behavior from
other interaction types.

```java
import cloud.operon.sdk.InteractionTypes;

var movements = client.getWorkstreamInteractions().interactions().stream()
    .filter(interaction ->
        InteractionTypes.MOVEMENT.equals(interaction.type()))
    .toList();

movements.forEach(interaction ->
    System.out.println(interaction.id() + " " + interaction.name())
);
```

`movements` contains every configured movement interaction in the fetched
catalog. Filtering is local and does not establish membership or submission
eligibility.

### Fetch Workstream participants

Use this when a workflow needs to inspect participant identifiers and DIDs from
the authenticated Workstream.

```java
var participants = client.getWorkstreamParticipants();
participants.participants().forEach(participant ->
    System.out.println(participant.id() + " " + participant.did())
);
```

Each returned participant exposes the identity data supplied by Operon. Select
from that catalog rather than assuming a fixed participant ID or inventing a
DID.

### Generate and validate signatures

Use this to sign exact payload bytes and verify their Operon signature headers
without submitting a transaction.

```java
import java.nio.charset.StandardCharsets;

byte[] payload = "{\"caseId\":\"case-123\"}"
    .getBytes(StandardCharsets.UTF_8);
var headers = client.generateSignatureHeaders(payload, null);
var validation = client.validateSignatureHeaders(payload, headers);

System.out.println(validation.status());
```

Validation first checks the payload hash locally. When it matches, the SDK sends
the raw payload bytes to Operon's remote signature-verification endpoint. The
bytes must remain identical because even a serialization or whitespace change
changes the hash; neither operation submits a transaction.

## Lookup and submission behavior

`findStateBySourceCode` and `findInteractionBySourceCode` trim the requested and
catalog values, compare case-insensitively, and return the first match. Blank or
unknown codes return `Optional.empty()`. Lookup does not filter by status:
active, inactive, archived, missing, and future status values remain
discoverable.

Under the current Client API contract, `getWorkstreamInteractions` returns the
complete interaction catalog at fetch time, with `hasMore()` false. An
interaction's `sourceCode` is discovery metadata and never transaction request
data. Only resolved platform IDs are submitted.

The server remains authoritative for Workstream membership, ownership, and
submission eligibility, so a successful local lookup does not guarantee a
successful submission. Administrators can change or remove mappings; refresh
catalogs and fail clearly rather than using a stale implicit fallback. Direct
IDs remain supported when the application owns authoritative values.

For transaction submission, the SDK hashes payload bytes locally with SHA-256,
and the transaction wire sends only `payloadHash`, not the raw payload.
Signature validation is different: `validateSignatureHeaders` compares the hash
locally, then sends the raw payload to Operon's remote verification endpoint.
Active time must be non-negative.

## API summary

- `Config`, `OperonClient`, `init`, `close`, `getWorkstream`,
  `getWorkstreamInteractions`, `getWorkstreamParticipants`, and
  `submitTransaction` cover the main client lifecycle and transaction flow.
- `Workstream.findStateBySourceCode` and
  `WorkstreamInteractionsResponse.findInteractionBySourceCode` resolve stable
  discovery metadata to platform IDs.
- `generateSignatureHeaders` and `validateSignatureHeaders` create and verify
  Operon signature headers.

## Development and packaging

Run Java checks from `java/`:

```bash
mvn clean test
mvn -DskipTests package
```

The `release` Maven profile attaches source and Javadoc jars, signs artifacts,
and publishes through the Central Portal. It is not active during ordinary
test or package commands and requires release-environment credentials.

Licensed under Apache-2.0.
