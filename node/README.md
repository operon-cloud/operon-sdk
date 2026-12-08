# Operon Node.js SDK

Use the Node.js SDK to tell Operon what happens in your application. When a
request arrives, you can record when work starts, who takes ownership, and
what gets decided. Operon groups those events into a Case using the ID your
application already has. Requires Node.js 20 or newer.

## Installation

Download `operoncloud-operon-sdk-2.0.0.tgz` from the
[v2.0.0 release](https://github.com/operon-cloud/operon-sdk/releases/tag/v2.0.0).
Run this command in your application, with the archive in that directory.

```bash
npm install ./operoncloud-operon-sdk-2.0.0.tgz
```

## Report case activity

In Console, create a Workstream M2M client for an active Observation Workstream.
Enable **Observations** under **Allowed APIs**, associate your integration's
source DID, and enable capture for the event types you plan to report. Set
`OPERON_CLIENT_ID` and `OPERON_CLIENT_SECRET`. Reuse one `OperonClient`
across requests. `client.workstream()` uses the Workstream assigned to those
credentials.

The examples follow selected rows for `REQ-001` from the
[customer workbook](https://github.com/operon-cloud/operon-sdk/blob/main/examples/request-review-four-tabs.xlsx). They use
fictional names and adapt the workbook's self-assignment into a handoff
between two people.

| Workbook tab | SDK method | What to carry over |
| --- | --- | --- |
| Cases | `createCase` | Join `case_id` and `tags` to the first Movement. |
| Movements | `createCase` for the first Movement, then `reportMovement` | Destination state and optional reason, each with its code and name. |
| Assignments | `reportAssignment` | Queue and assignee operations, with the destination IDs and optional names for each set. |
| Decisions | `reportDecision` | Decision code and name, plus a reason code and name when supplied. |

A movement needs a state code or saved state ID. An assignment needs at
least one queue or assignee operation. A decision needs a decision code
or saved decision type ID.

Every report uses your application's case ID (`caseCorrelationId`) and event
timestamp (`occurredAt`). Pass the source's `event_id` as `eventCorrelationId`
when available. If you omit it, Operon generates an ID and returns it in
`receipt.sourceEventId`. Sending again without an event ID generates another
ID. Use `actorExternalId` and `actorName` for `actor_id` and `actor_name`.
Omit `activeTimeSeconds` for a blank duration, and pass `0` for a measured zero.

```ts
import { OperonClient } from '@operoncloud/operon-sdk';

const client = new OperonClient({
  clientId: process.env.OPERON_CLIENT_ID,
  clientSecret: process.env.OPERON_CLIENT_SECRET,
});
const ws = client.workstream();

try {
  await client.init();

  // Maya opens REQ-001 in Draft. Carry over its tags from the Cases tab.
  const opening = await ws.createCase({
    eventCorrelationId: 'REQ-001-0001',
    caseCorrelationId: 'REQ-001',
    occurredAt: '2026-11-25T21:14:27.815824798Z',
    actorExternalId: 'sandbox-requester',
    actorName: 'Maya Patel',
    stateCode: 'DRAFT',
    stateName: 'Draft',
  }, ['lineOfBusiness:Services', 'customerCategory:Enterprise']);
  console.log(opening.receiptId);

  // Maya moves the request into review. Leave out its workbook event ID to show how Operon generates one.
  const movement = await ws.reportMovement({
    caseCorrelationId: 'REQ-001',
    occurredAt: '2026-11-27T13:53:17.352552827Z',
    actorExternalId: 'sandbox-requester',
    actorName: 'Maya Patel',
    stateCode: 'IN_REVIEW',
    stateName: 'In Review',
  });
  console.log(movement.sourceEventId);

  // Daniel is the actor. Elena receives the work and the queue stays the same.
  await ws.reportAssignment({
    eventCorrelationId: 'REQ-001-0006',
    caseCorrelationId: 'REQ-001',
    occurredAt: '2026-11-27T13:53:17.352552827Z',
    actorExternalId: 'review-coordinator-17',
    actorName: 'Daniel Brooks',
    assigneeOperation: 'set',
    assigneeExternalId: 'sandbox-reviewer',
    assigneeName: 'Elena Ruiz',
  });

  await ws.reportDecision({
    eventCorrelationId: 'REQ-001-0007',
    caseCorrelationId: 'REQ-001',
    occurredAt: '2026-11-28T05:38:11.074589644Z',
    actorExternalId: 'sandbox-reviewer',
    actorName: 'Elena Ruiz',
    decisionCode: 'APPROVED',
    decisionName: 'Approved',
  });
} finally {
  await client.close();
}
```

Publication creates the Case for a new source case ID. For an existing Case,
`createCase` adds a Movement and merges the `name:value` tags. All three
`report*` methods accept tags as an optional second argument. Tag matching
ignores letter case across the full pair, so one name can have several
values. Omitted or empty tags preserve existing tags.

Use `queueOperation: 'set'` with `queueExternalId` and an optional
`queueName` to set the queue. Use `'clear'` and omit the ID and name to
clear that role. Omitting an operation leaves that role as it is. Use
`childId` when a Decision applies to one item within the Case.

### Read configuration, receipts, and cases

`ws.getConfiguration()` returns the Workstream name, capture settings, and
catalogs. Use `statesForSystem(configuration, systemId)` to read a System's
mapped states. Use the IDs from `configuration.resources` or
`ws.listResources()` for saved resources. For each actor, queue, or assignee,
provide either its Operon Resource ID or its external ID, with an optional name.

A receipt acknowledges that Operon queued the event for publication.
`ws.getReceipt(receipt.receiptId)` checks its status while it is available.
Failed receipts include `failureCode`. Receipts can expire after publication.
When returned, `receipt.caseId` contains Operon's platform case ID.
After publication, you can also resolve your own ID with
`ws.lookupCaseByCorrelationId('REQ-001')`. Use `ws.listCases()` for recent
activity and use a platform ID with `ws.getCase(caseId)` or
`ws.getCaseHistory(caseId)` for the published case and its history.

The history call returns `CASE_HISTORY_TOO_LARGE` if the history exceeds
the response limit.

## Authentication

External integrations use Operon-issued client credentials. The SDK exchanges
them for short-lived access tokens and manages renewal. Store credentials in a
server-side secret manager; never embed them in browser or mobile code.
Create the scoped M2M client as described in
[Activate and connect](https://console.operon.cloud/getting-started-guide#activate-and-connect).

## Client lifecycle

Create one `OperonClient` per Operon credential configuration and reuse it for
the application lifetime. Call `init` once during startup to surface
authentication errors early. Client operations also initialize lazily, so do
not create or initialize a client for every request. The client
caches and renews access tokens automatically. Call `close` once during
application shutdown. In serverless code, create the client outside the handler
so warm invocations can reuse it; use separate clients for separate credential
sets.

## Development and packaging

Run the package checks from `node/`.

```bash
npm ci
npm test
npm run lint
npm run build
npm pack --dry-run
```

`npm pack --dry-run` shows the package contents without publishing; none of
these commands publishes a package.

Licensed under MIT.
