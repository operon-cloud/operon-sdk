# Operon Node.js SDK

TypeScript and JavaScript client for Operon transaction, Workstream, signature,
and session APIs. Requires Node.js 20 or newer.

## Installation

```bash
npm install @operoncloud/operon-sdk@1.4.2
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
  findWorkstreamStateBySourceCode
} from '@operoncloud/operon-sdk';

const workstream = await client.getWorkstream();
const state = findWorkstreamStateBySourceCode(workstream, 'READY_FOR_REVIEW');
if (!state) throw new Error('state mapping not configured');

const transaction = await client.submitTransaction({
  correlationId: 'case-123',
  interactionId: 'int-review',
  stateId: state.id,
  stateLabel: state.name,
  activeTimeSeconds: 37,
  payload: { caseId: 'case-123' }
});

const catalog = await client.getWorkstreamInteractions();
const movements = catalog.interactions.filter(
  (interaction) => interaction.type === INTERACTION_TYPE_MOVEMENT
);
```

`sourceCode` belongs to the Workstream catalog; submit the resolved `stateId`,
not the source code. Active time must be non-negative. Payload values are hashed
locally with SHA-256, and only `payloadHash` is sent over the transaction wire.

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
