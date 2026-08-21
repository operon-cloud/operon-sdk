# Operon Node.js SDK

TypeScript and JavaScript client for Operon transaction, Workstream, and
signature APIs. Requires Node.js 20 or newer.

## Installation

```bash
npm install @operoncloud/operon-sdk@1.5.0
```

## Complete quickstart

See
[Reuse one client and submit in the Console guide](https://console.operon.cloud/getting-started-guide#sdk-integration)
for the setup and lifecycle behind this example.

This ESM TypeScript example separates application startup from transaction use.

### 1. Create one reusable client

```ts
import {
  OperonClient,
  createConfig,
  findWorkstreamInteractionBySourceCode,
  findWorkstreamStateBySourceCode
} from '@operoncloud/operon-sdk';

const client = new OperonClient(
  createConfig({
    clientId: process.env.OPERON_CLIENT_ID!,
    clientSecret: process.env.OPERON_CLIENT_SECRET!
  })
);

await client.init();
```

### 2. Submit transactions with the reusable client

Call this operation whenever work is completed; do not construct another
`OperonClient` inside it.

```ts
async function submitClaimReview(client: OperonClient): Promise<void> {
  const workstream = await client.getWorkstream();
  const state = findWorkstreamStateBySourceCode(workstream, 'READY_FOR_REVIEW');
  if (!state) {
    throw new Error('state mapping not configured');
  }

  const interactions = await client.getWorkstreamInteractions();
  const interaction = findWorkstreamInteractionBySourceCode(
    interactions,
    'CLAIM_REVIEWED'
  );
  if (!interaction) {
    throw new Error('interaction mapping not configured');
  }

  const transaction = await client.submitTransaction({
    correlationId: 'case-123',
    interactionId: interaction.id,
    stateId: state.id,
    stateLabel: state.name,
    activeTimeSeconds: 37,
    payload: { caseId: 'case-123' }
  });

  console.log(transaction.id);
}

try {
  await submitClaimReview(client);
} finally {
  // In a long-running service, move this to the application shutdown hook.
  await client.close();
}
```

When omitted, the Workstream ID comes from the token context; the optional
`workstreamId` argument on `getWorkstream` and catalog methods is an explicit
override.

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
not create or initialize a client for every request or transaction. The client
caches and renews access tokens automatically. Call `close` once during
application shutdown. In serverless code, create the client outside the handler
so warm invocations can reuse it; use separate clients for separate credential
sets.

## Cookbook

Assume `client` is initialized for the recipes below.

### Resolve state and interaction code names to platform IDs

Configure and maintain these mappings using
[Source Codes in the Console guide](https://console.operon.cloud/getting-started-guide#source-codes).

Use configured `sourceCode` code names to discover the current Operon platform
IDs. States are included in the Workstream response; interactions are returned
by a separate catalog call. Refresh both when configuration can change.

```ts
const workstream = await client.getWorkstream();
const state = findWorkstreamStateBySourceCode(workstream, 'READY_FOR_REVIEW');
if (!state) {
  throw new Error('state mapping not configured');
}

const interactions = await client.getWorkstreamInteractions();
const interaction = findWorkstreamInteractionBySourceCode(
  interactions,
  'CLAIM_REVIEWED'
);
if (!interaction) {
  throw new Error('interaction mapping not configured');
}
```

The returned `stateId` and `interactionId` values are the platform IDs to
submit. Clone safety comes from resolving each Workstream's current mappings,
rather than retaining an ID copied from another Workstream. The current Client
API returns a complete interaction catalog with `hasMore` false at fetch time;
administrators can change or clear mappings, so refresh and fail instead of
using a stale fallback.

### Submit using platform ID values

Use this when your integration configuration already stores the current
Workstream's Operon-generated state and interaction platform IDs. Do not place
state or interaction code names in the ID fields.

```ts
const platformStateId = 'state-id-from-operon';
const platformInteractionId = 'interaction-id-from-operon';

const transaction = await client.submitTransaction({
  correlationId: 'case-123',
  interactionId: platformInteractionId,
  stateId: platformStateId,
  activeTimeSeconds: 37,
  payload: { caseId: 'case-123' }
});

console.log(transaction.id);
```

This skips code-name lookup and submits the platform ID values directly. The
integration is responsible for keeping stored IDs aligned with the intended
Workstream configuration.

### Fetch and filter Workstream states

The state catalog is part of the Workstream response; there is no separate
state-catalog request.

```ts
import { activeWorkstreamStates } from '@operoncloud/operon-sdk';

const workstream = await client.getWorkstream();
const activeStates = activeWorkstreamStates(workstream);
for (const state of activeStates) {
  console.log(state.id, state.name);
}
```

`activeWorkstreamStates` filters locally and preserves Workstream order. Fetch
the Workstream again when state configuration may have changed.

### Fetch and filter Workstream interactions

Use the interaction catalog to select only movement-type interactions.

```ts
import { INTERACTION_TYPE_MOVEMENT } from '@operoncloud/operon-sdk';

const catalog = await client.getWorkstreamInteractions();
const movements = catalog.interactions.filter(
  (interaction) => interaction.type === INTERACTION_TYPE_MOVEMENT
);
```

`movements` contains the fetched movement interactions for the selected
Workstream. Filtering is a client-side selection step and does not establish
membership or submission eligibility.

### Fetch Workstream participants

Use the participant catalog when you need to inspect configured participant IDs and DIDs.

```ts
const participants = await client.getWorkstreamParticipants();
for (const participant of participants.participants) {
  console.log(participant.id, participant.did);
}
```

Each returned item exposes its `id` and `did` for inspection. Do not infer a
DID from an interaction unless the API has supplied it or you resolve its
`targetParticipantId` against this catalog.

### Generate and validate signatures

Use signature headers to authenticate an exact logical payload without submitting a transaction.

```ts
const payload = '{"caseId":"case-123"}';
const headers = await client.generateSignatureHeadersFromString(payload);
const validation = await client.validateSignatureHeadersFromString(payload, headers);

console.log(validation.status);
```

Validation first checks the local SHA-256 payload hash against the supplied
headers, then sends the raw payload bytes to the Operon verification endpoint.
The bytes must remain identical—changing whitespace or serialization changes
the hash—and this recipe does not submit anything.

## Lookup and submission behavior

Source-code helpers trim values, compare case-insensitively, and return the
first match; blank or unknown source codes return `undefined`. Lookup
does not filter by status: active, inactive, archived, missing, and future
status values remain discoverable. The current
Client API fetch returns a complete interaction catalog with `hasMore` false at
that time. Source codes are configuration only: they are never serialized into
a transaction, and only resolved IDs are submitted.

The server remains authoritative for membership, ownership, and eligibility
validation. Administrators may change or clear source-code mappings, so refresh
catalogs and fail rather than falling back to stale IDs; direct platform IDs
remain supported when the integration stores current values for the intended
Workstream. The SDK hashes a payload locally and
sends only its hash on the transaction wire. Signature validation separately
sends the raw payload bytes to the Operon verification endpoint after the local
hash check. `activeTimeSeconds` must be non-negative.

## API summary

Package-root exports include `OperonClient`, `createConfig`, the source-code
lookup helpers, and interaction constants. Client methods include `init`,
`close`, `submitTransaction`, `getWorkstream`, `getWorkstreamInteractions`,
`getWorkstreamParticipants`, `generateSignatureHeadersFromString`, and
`validateSignatureHeadersFromString`.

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

Licensed under Apache-2.0.
