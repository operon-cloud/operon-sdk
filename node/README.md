# Operon Node.js SDK

TypeScript and JavaScript client for Operon transaction, Workstream, signature,
and session APIs. Requires Node.js 20 or newer.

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

## Authentication alternatives

### Injected token provider

Use a provider when your application already obtains scoped access tokens.

```ts
import {
  OperonClient,
  createConfig,
  type TokenProvider
} from '@operoncloud/operon-sdk';

const provider: TokenProvider = {
  async token(signal) {
    const token = await tokenService.getScopedToken({ signal });
    return {
      accessToken: token.value,
      expiresAt: token.expiresAt,
      participantDid: token.participantDid,
      workstreamId: token.workstreamId
    };
  },
  async forceRefresh(signal) {
    const token = await tokenService.refreshScopedToken({ signal });
    return { accessToken: token.value, expiresAt: token.expiresAt };
  }
};

const client = new OperonClient(createConfig({ tokenProvider: provider }));
```

Provider mode cannot be combined with client ID, client secret, token URL,
scope, or audience settings. `forceRefresh` is optional; the provider owns its
cache and refresh policy. For one `submitTransaction` operation, the client
selects one operation token and reuses it for managed signing and transaction
creation.

### Personal access token (PAT)

Use a PAT for standalone Client API helpers or scripts that do not construct an
`OperonClient`.

```ts
import { fetchWorkstream } from '@operoncloud/operon-sdk';

const pat = process.env.OPERON_PAT!;
const workstream = await fetchWorkstream({}, pat);
```

Treat a PAT as a secret, scope it narrowly, and rotate it before its configured
lifetime expires. The complete PAT submission recipe appears below.

## Cookbook

Assume `client` is initialized unless a recipe explicitly uses standalone PAT
helpers.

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

### Validate a session and configure heartbeat

Use PAT session validation independently from client heartbeat configuration.

```ts
import {
  OperonClient,
  createConfig,
  validateSession
} from '@operoncloud/operon-sdk';

const pat = process.env.OPERON_PAT!;
const session = await validateSession({}, pat);
console.log(session.participantDid);

const heartbeatClient = new OperonClient(
  createConfig({
    clientId: process.env.OPERON_CLIENT_ID!,
    clientSecret: process.env.OPERON_CLIENT_SECRET!,
    sessionHeartbeatIntervalMs: 30_000
  })
);

try {
  await heartbeatClient.init();
} finally {
  await heartbeatClient.close();
}
```

`validateSession` validates a PAT and returns session metadata; a positive
`sessionHeartbeatIntervalMs` makes an initialized client maintain its session.
Always close the heartbeat client to stop its timer.

### Submit using PAT helpers

Use this standalone flow when a PAT, rather than `OperonClient`, authenticates the full submission.

```ts
import { createHash } from 'node:crypto';
import {
  DEFAULT_SIGNING_ALGORITHM,
  fetchWorkstream,
  fetchWorkstreamInteractions,
  fetchWorkstreamParticipants,
  findWorkstreamInteractionBySourceCode,
  findWorkstreamStateBySourceCode,
  signHashWithPAT,
  submitTransactionWithPAT
} from '@operoncloud/operon-sdk';

const pat = process.env.OPERON_PAT!;
const workstream = await fetchWorkstream({}, pat);
const state = findWorkstreamStateBySourceCode(workstream, 'READY_FOR_REVIEW');
if (!state) {
  throw new Error('state mapping not configured');
}

const interactions = await fetchWorkstreamInteractions({}, pat);
const interaction = findWorkstreamInteractionBySourceCode(
  interactions,
  'CLAIM_REVIEWED'
);
if (!interaction) {
  throw new Error('interaction mapping not configured');
}
if (!interaction.targetParticipantId) {
  throw new Error('interaction target participant is not configured');
}

const participants = await fetchWorkstreamParticipants({}, pat);
if (participants.hasMore) {
  throw new Error('participant catalog is incomplete; cannot resolve interaction target DID');
}
const targetParticipant = participants.participants.find(
  (participant) => participant.id === interaction.targetParticipantId
);
if (!targetParticipant?.did) {
  throw new Error('interaction target participant DID is not configured');
}

const payload = '{"caseId":"case-123"}';
const hash = createHash('sha256').update(payload).digest('base64url');
const signature = await signHashWithPAT({}, pat, hash, DEFAULT_SIGNING_ALGORITHM);

const transaction = await submitTransactionWithPAT({}, pat, {
  correlationId: 'case-123',
  interactionId: interaction.id,
  targetDid: targetParticipant.did,
  stateId: state.id,
  stateLabel: state.name,
  activeTimeSeconds: 37,
  payload,
  signature
});

console.log(transaction.id);
```

The PAT helpers derive an omitted Workstream ID from the PAT context and submit
the signed payload hash. A public `WorkstreamInteraction` has
`targetParticipantId`, not `targetDid`; resolve that ID through participants
and stop if the catalog is incomplete or no DID is available.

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

Package-root exports include `OperonClient`, `createConfig`, `TokenProvider`,
the source-code lookup helpers, interaction constants, `validateSession`, and
PAT helpers: `fetchWorkstream`, `fetchWorkstreamInteractions`,
`fetchWorkstreamParticipants`, `signHashWithPAT`, and
`submitTransactionWithPAT`. Client methods include `init`, `close`,
`submitTransaction`, `getWorkstream`, `getWorkstreamInteractions`,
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
