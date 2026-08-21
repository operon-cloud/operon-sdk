# Operon Node.js SDK

TypeScript and JavaScript client for Operon transaction, Workstream, signature,
and session APIs. Requires Node.js 20 or newer.

## Installation

```bash
npm install @operoncloud/operon-sdk@1.5.0
```

## Client Credentials

```ts
import { OperonClient, createConfig } from '@operoncloud/operon-sdk';

const client = new OperonClient(
  createConfig({
    clientId: process.env.OPERON_CLIENT_ID!,
    clientSecret: process.env.OPERON_CLIENT_SECRET!
  })
);

await client.init();
```

## Injected Provider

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

Provider mode cannot include client ID, client secret, token URL, scope, or
audience settings. The provider owns token caching and refresh; `forceRefresh`
is optional. For each `submitTransaction` call, the SDK enriches interaction
metadata, selects one operation token, and reuses it for managed signing and
transaction creation.

## State And Transaction Data

```ts
import {
  INTERACTION_TYPE_MOVEMENT,
  findWorkstreamInteractionBySourceCode,
  findWorkstreamStateBySourceCode
} from '@operoncloud/operon-sdk';

const workstream = await client.getWorkstream();
const state = findWorkstreamStateBySourceCode(workstream, 'READY_FOR_REVIEW');
if (!state) throw new Error('state mapping not configured');

const catalog = await client.getWorkstreamInteractions();
const interaction = findWorkstreamInteractionBySourceCode(
  catalog,
  'CLAIM_REVIEWED'
);
if (!interaction) throw new Error('interaction mapping not configured');

const transaction = await client.submitTransaction({
  correlationId: 'case-123',
  interactionId: interaction.id,
  stateId: state.id,
  stateLabel: state.name,
  activeTimeSeconds: 37,
  payload: { caseId: 'case-123' }
});

const movements = catalog.interactions.filter(
  (catalogInteraction) => catalogInteraction.type === INTERACTION_TYPE_MOVEMENT
);
```

`WorkstreamInteraction.sourceCode` exposes interaction configuration; resolve
it with the package-root `findWorkstreamInteractionBySourceCode` helper. State
`sourceCode` resolves to `stateId`; interaction `sourceCode` resolves to
`interactionId`. Neither source code belongs in transaction JSON. Active time
must be non-negative. Payload values are hashed locally with SHA-256, and only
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
- PAT helpers such as `submitTransactionWithPAT` and `fetchWorkstream`
- `validateSession` and optional session heartbeat configuration

## Development

```bash
npm run lint
npm test
npm run build
```

Licensed under Apache-2.0.
