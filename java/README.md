# Operon Java SDK

Use the Java SDK to record when a request enters a state, who takes ownership,
and what gets decided. Operon groups those events into a Case using your
application's case ID.

## Installation

Use Java 17 or later. Download `operon-sdk-2.0.0.jar` and
`operon-sdk-2.0.0.pom` from the
[v2.0.0 release](https://github.com/operon-cloud/operon-sdk/releases/tag/v2.0.0).
Run this command in the download directory to install both files in your
local Maven repository.

```bash
mvn install:install-file -Dfile=operon-sdk-2.0.0.jar -DpomFile=operon-sdk-2.0.0.pom
```

Add the dependency to your application's `pom.xml`.

```xml
<dependency>
    <groupId>cloud.operon</groupId>
    <artifactId>operon-sdk</artifactId>
    <version>2.0.0</version>
</dependency>
```

For Gradle, resolve the local build with `mavenLocal()` and use
`implementation("cloud.operon:operon-sdk:2.0.0")`.

## Report case activity

In Console, create a Workstream M2M client for an active Observation Workstream.
Enable **Observations** under **Allowed APIs** and associate your integration's
source DID. Enable capture for the event types you plan to report. Set
`OPERON_CLIENT_ID` and `OPERON_CLIENT_SECRET` in your
application's environment. `client.workstream()` uses the Workstream assigned
to those credentials.

The examples follow selected rows for `REQ-001` from the
[customer workbook](../examples/request-review-four-tabs.xlsx). They use
fictional names and adapt the workbook's self-assignment into a handoff
between two people.

| Workbook tab | Java call | What to carry over |
| --- | --- | --- |
| Cases | `createCase` | Join `case_id` and `tags` to the first Movement for that case. |
| Movements | `createCase` for the opening row, then `reportMovement` | Destination state and optional movement reason, each with its code and name. |
| Assignments | `reportAssignment` | Queue and assignee operations, with the destination IDs and names for each set. |
| Decisions | `reportDecision` | Decision code and name, plus reason code and name when supplied. |

A movement needs a state code or saved state ID. An assignment needs at
least one queue or assignee operation. A decision needs a decision code
or saved decision type ID.

Every report builder takes a Case correlation ID and an event timestamp.
These correspond to `case_id` and `timestamp` on all three event tabs. If
your source has an `event_id`, set `eventCorrelationId`. When the ID is
omitted or empty, Operon generates one and returns it in
`receipt.sourceEventId()`. Submitting again without an ID generates a new
ID, even for the same Case and timestamp. Use `actorExternalId` and
`actorName` for `actor_id` and `actor_name`. For `active_time_seconds`,
leave the builder option unset for a blank cell and use
`activeTimeSeconds(0)` for a measured zero.

### Open a case

In the workbook, Maya Patel opens `REQ-001` in Draft with event
`REQ-001-0001`. Report that Movement once with both tags. You can use a new
actor ID on the first report. The optional name records what your source
called the actor at the time.

```java
import cloud.operon.sdk.Config;
import cloud.operon.sdk.Movement;
import cloud.operon.sdk.OperonClient;
import java.time.Instant;

public class RequestReview {
    public static void main(String[] args) throws Exception {
        var config = Config.builder()
            .clientId(System.getenv("OPERON_CLIENT_ID"))
            .clientSecret(System.getenv("OPERON_CLIENT_SECRET"))
            .build();

        try (var client = new OperonClient(config)) {
            client.init();
            var ws = client.workstream();
            var opening = Movement.builder("REQ-001", Instant.parse("2026-11-25T21:14:27.815824798Z"))
                .eventCorrelationId("REQ-001-0001")
                .actorExternalId("sandbox-requester")
                .actorName("Maya Patel")
                .stateCode("DRAFT")
                .stateName("Draft")
                .build();
            var receipt = ws.createCase(opening, "lineOfBusiness:Services", "customerCategory:Enterprise");
            System.out.println(receipt.receiptId());
        }
    }
}
```

Publication creates the Case for a new source Case ID. If the Case already
exists for this source, publication adds the Movement to it. Tags use
`name:value` strings and merge into the Case. Matching ignores letter case
across the full pair, so two different values can share a name. Omit the tag
arguments to preserve existing tags.

### Report case activities as observations

A **Movement** records which state the Case entered. An **Assignment** records
a change to its queue or assignee. A **Decision** records an outcome for
the Case or an item within it. Run the following snippets with the same
`ws` and the `Instant` import from the opening example.

#### Movement

Maya Patel moves the request into review. This example illustrates a source
that has no event ID for the Movement.

```java
var movement = Movement.builder("REQ-001", Instant.parse("2026-11-27T13:53:17.352552827Z"))
    .actorExternalId("sandbox-requester")
    .actorName("Maya Patel")
    .stateCode("IN_REVIEW")
    .stateName("In Review")
    .build();
var movementReceipt = ws.reportMovement(movement);
System.out.println(movementReceipt.sourceEventId());
```

#### Assignment

Daniel Brooks assigns the Case to Elena Ruiz. Daniel is the actor because
he made the change. Elena is the assignee because she receives the work.

```java
import cloud.operon.sdk.Assignment;
import cloud.operon.sdk.AssignmentOperation;

// In your application method
var assignment = Assignment.builder("REQ-001", Instant.parse("2026-11-27T13:53:17.352552827Z"))
    .eventCorrelationId("REQ-001-0006")
    .actorExternalId("review-coordinator-17")
    .actorName("Daniel Brooks")
    .assigneeOperation(AssignmentOperation.SET)
    .assigneeExternalId("sandbox-reviewer")
    .assigneeName("Elena Ruiz")
    .build();
ws.reportAssignment(assignment);
```

Omitting an operation keeps its current value. To set the queue, call
`queueOperation(AssignmentOperation.SET)` and provide `queueExternalId` and
an optional `queueName`. To clear the queue or assignee, use
`AssignmentOperation.CLEAR` and leave the ID and name unset for that role.
Later reports can use a new name for the same ID. Earlier events keep the
name recorded at the time.

#### Decision

Elena Ruiz approves the request. The workbook leaves the reason fields
blank for this row.

```java
import cloud.operon.sdk.Decision;

// In your application method
var decision = Decision.builder("REQ-001", Instant.parse("2026-11-28T05:38:11.074589644Z"))
    .eventCorrelationId("REQ-001-0007")
    .actorExternalId("sandbox-reviewer")
    .actorName("Elena Ruiz")
    .decisionCode("APPROVED")
    .decisionName("Approved")
    .build();
ws.reportDecision(decision);
```

### Add case tags later

The workbook stores tags on its Cases tab. If a new decision identifies an
expedited request, include that tag with the decision by calling
`ws.reportDecision(decision, "priority:expedited")`. `reportMovement` and
`reportAssignment` accept optional tag arguments in the same way.

### Read configuration, receipts, and published Cases

Call `ws.getConfiguration()` for the Workstream's name, capture settings,
states, systems, movement reasons, decision types, decision reasons, and saved
resources. Use source codes from your application or platform IDs from the
catalogs. `configuration.statesForSystem(systemId)` lists the states mapped
to a saved System.

Call `ws.listResources()` to retrieve the saved resource directory. To use
one of those resources, provide its `resourceId()` through `actorResourceId`,
`queueResourceId`, or `assigneeResourceId`. Use one ID per role. The optional
name works with either a platform Resource ID or your application's external
ID. When you send your own IDs, you can skip the resource lookup.

Each report returns a receipt. Acceptance means the event is queued for
publication. Call `ws.getReceipt(receipt.receiptId())` to check its status
while publication is pending. A failed receipt includes a failure code.
`receipt.caseCorrelationId()` carries your application's Case ID.
`receipt.caseId()` carries Operon's platform Case ID when available and is
`null` when omitted. After publication, receipts can expire.

Call `ws.lookupCaseByCorrelationId("REQ-001")` to find the published Case
using your application's ID. Use `ws.getCase(caseId)` when you have
Operon's platform ID, `ws.listCases()` for the most recently active Cases,
and `ws.getCaseHistory(caseId)` for the ordered event history.

The history call returns `CASE_HISTORY_TOO_LARGE` if the history exceeds
the response limit.

## Authentication and client lifecycle

Follow the Console guide to create a scoped M2M client. Store its credentials
in a server-side secret manager. [Activate and connect](https://console.operon.cloud/getting-started-guide#activate-and-connect)

Create one `OperonClient` per credential configuration and reuse it for the
application lifetime. Call `init()` during startup to surface authentication
errors early, or let the first request initialize the client. The SDK caches
and renews access tokens automatically. Call `close()` during shutdown, or
use try-with-resources. In a serverless application, create the client outside
the handler so warm invocations can reuse it.

## Development and packaging

Run these commands from the `java/` directory:

```bash
mvn clean test
mvn -DskipTests package
```

The `release` Maven profile attaches source and Javadoc jars and signs artifacts
for the Central Portal. It requires release-environment credentials.

Licensed under MIT.
