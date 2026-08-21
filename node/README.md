# Operon Node.js SDK

TypeScript and JavaScript client for Operon transaction, Workstream, and
signature APIs. Requires Node.js 20 or newer.

## Installation

```bash
npm install @operoncloud/operon-sdk@1.5.0
```

## Complete quickstart

This ESM TypeScript example resolves configured source codes and submits a
transaction with client credentials.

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

try {
  await client.init();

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
} finally {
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

## Cookbook

Assume `client` is initialized for the recipes below.

### Refresh catalogs and resolve source codes

Use fresh Workstream and interaction data when configuration can change.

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

The returned state and interaction IDs are the values to submit. Clone safety
comes from resolving each Workstream's current mappings, rather than retaining
an ID copied from another Workstream. The current Client API returns a complete
interaction catalog with `hasMore` false at fetch time; administrators can
change or clear mappings, so refresh and fail instead of using a stale fallback.

### Submit with known IDs

Use direct IDs when your integration is already configured with authoritative IDs.

```ts
const knownStateId = 'state-owned-by-my-application';
const knownInteractionId = 'interaction-owned-by-my-application';

const transaction = await client.submitTransaction({
  correlationId: 'case-123',
  interactionId: knownInteractionId,
  stateId: knownStateId,
  activeTimeSeconds: 37,
  payload: { caseId: 'case-123' }
});

console.log(transaction.id);
```

Direct ID submission is authoritative and supported. It avoids a lookup, but
the caller remains responsible for keeping those IDs aligned with the intended
Workstream configuration.

### Fetch and filter movement interactions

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
catalogs and fail rather than falling back to stale IDs; direct IDs remain
supported when they are authoritative. The SDK hashes a payload locally and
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
