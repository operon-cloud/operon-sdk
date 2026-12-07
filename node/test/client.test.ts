import { createHash } from 'node:crypto';

import { afterEach, describe, expect, test, vi } from 'vitest';

import type { TokenProvider } from '../src/auth/provider.js';
import { OperonClient } from '../src/client.js';
import { createConfig } from '../src/config.js';
import { ApiError, ValidationError } from '../src/errors.js';
import { findWorkstreamInteractionBySourceCode } from '../src/index.js';
import {
  HEADER_OPERON_DID,
  HEADER_OPERON_PAYLOAD_HASH,
  HEADER_OPERON_SIGNATURE,
  HEADER_OPERON_SIGNATURE_ALGO,
  HEADER_OPERON_SIGNATURE_KEY
} from '../src/transactions.js';
import type { AccessToken } from '../src/types.js';

const BASE_URL = 'https://api.example.com/client-api';
const TOKEN_URL = 'https://auth.example.com/oauth/token';

function buildResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' }
  });
}

function buildToken(claims: Record<string, unknown>): string {
  return `header.${Buffer.from(JSON.stringify(claims)).toString('base64url')}.sig`;
}

describe('OperonClient', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  test('validates raw provider config even when fetchImpl is supplied', () => {
    const tokenProvider: TokenProvider = {
      token: vi.fn().mockResolvedValue({ accessToken: 'provider-token' })
    };

    expect(
      () =>
        new OperonClient({
          tokenProvider,
          clientId: 'mixed-client',
          fetchImpl: vi.fn()
        })
    ).toThrow('tokenProvider cannot be used with client credential settings');
  });

  test('submits transaction with self-signing and actor/assignee fields', async () => {
    const fetchCalls: Array<{ url: string; init?: RequestInit }> = [];
    const interactions = [
      {
        id: 'int-123',
        workstreamId: 'wstr-1',
        sourceParticipantId: 'part-1',
        targetParticipantId: 'part-2'
      }
    ];
    const participants = [
      { id: 'part-1', did: 'did:example:source' },
      { id: 'part-2', did: 'did:example:target' }
    ];

    const fetchImpl = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      fetchCalls.push({ url, init });

      if (url === TOKEN_URL) {
        return buildResponse({
          access_token: buildToken({ participant_did: 'did:example:cached', workstream_id: 'wstr-1' }),
          token_type: 'Bearer',
          expires_in: 300
        });
      }

      if (url === `${BASE_URL}/v1/interactions`) {
        return buildResponse({ data: interactions });
      }

      if (url === `${BASE_URL}/v1/participants`) {
        return buildResponse({ data: participants });
      }

      if (url === `${BASE_URL}/v1/dids/self/sign`) {
        return buildResponse({
          signature: {
            algorithm: 'EdDSA',
            value: 'signed-value',
            keyId: ''
          }
        });
      }

      if (url === `${BASE_URL}/v1/transactions`) {
        const body = init?.body ? JSON.parse(init.body as string) : {};
        expect(body.workstreamId).toBe('wstr-1');
        expect(body.sourceDid).toBe('did:example:source');
        expect(body.targetDid).toBe('did:example:target');
        expect(body.actorExternalId).toBe('agent-1');
        expect(body.actorExternalDisplayName).toBe('Agent One');
        expect(body.actorExternalSource).toBe('crm');
        expect(body.assigneeExternalId).toBe('owner-2');
        expect(body.assigneeExternalDisplayName).toBe('Owner Two');
        expect(body.assigneeExternalSource).toBe('crm');
        expect(body.activeTimeSeconds).toBe(42);

        return buildResponse({
          ...body,
          id: 'txn-123',
          status: 'PENDING',
          createdAt: '2025-01-01T00:00:00Z',
          updatedAt: '2025-01-01T00:00:00Z',
          timestamp: body.timestamp
        });
      }

      throw new Error(`unexpected fetch call to ${url}`);
    });

    const client = new OperonClient(
      createConfig({
        baseUrl: BASE_URL,
        tokenUrl: TOKEN_URL,
        clientId: 'client',
        clientSecret: 'secret',
        fetchImpl
      })
    );

    const result = await client.submitTransaction({
      correlationId: 'corr-1',
      interactionId: 'int-123',
      payload: { foo: 'bar' },
      actorExternalId: 'agent-1',
      actorExternalDisplayName: 'Agent One',
      actorExternalSource: 'crm',
      assigneeExternalId: 'owner-2',
      assigneeExternalDisplayName: 'Owner Two',
      assigneeExternalSource: 'crm',
      activeTimeSeconds: 42
    });

    expect(result.id).toBe('txn-123');
    expect(result.activeTimeSeconds).toBe(42);
    expect(result.signature.value).toBe('signed-value');
    expect(result.signature.keyId).toBe('did:example:source#keys-1');
    expect(fetchImpl).toHaveBeenCalledTimes(5);

    const transactionCall = fetchCalls.find((call) => call.url.endsWith('/v1/transactions'));
    expect(transactionCall).toBeDefined();
    const requestBody = JSON.parse(transactionCall!.init!.body as string) as Record<string, unknown>;
    expect(requestBody.payloadData).toBeUndefined();
    expect(requestBody.payloadHash).toMatch(/^[A-Za-z0-9_-]+$/);
  });

  test('uses one current provider token for managed sign and submit', async () => {
    const tokens: AccessToken[] = [
      {
        accessToken: 'initial-token',
        participantDid: 'did:example:initial',
        workstreamId: 'wstr-1'
      },
      {
        accessToken: 'catalog-token',
        participantDid: 'did:example:catalog',
        workstreamId: 'wstr-1'
      },
      {
        accessToken: 'operation-token',
        participantDid: 'did:example:operation',
        workstreamId: 'wstr-1'
      }
    ];
    const tokenProvider: TokenProvider = {
      token: vi.fn(async () => {
        const token = tokens.shift();
        if (!token) {
          throw new Error('unexpected token request');
        }
        return token;
      })
    };
    const authorization: Record<string, string | null> = {};
    let transactionBody: Record<string, unknown> | undefined;

    const fetchImpl = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url === `${BASE_URL}/v1/interactions`) {
        return buildResponse({
          data: [
            {
              id: 'int-operation',
              workstreamId: 'wstr-1',
              sourceParticipantId: 'part-1',
              targetParticipantId: 'part-2'
            }
          ]
        });
      }
      if (url === `${BASE_URL}/v1/participants`) {
        return buildResponse({
          data: [
            { id: 'part-1', did: 'did:example:source' },
            { id: 'part-2', did: 'did:example:target' }
          ]
        });
      }
      if (url === `${BASE_URL}/v1/dids/self/sign`) {
        authorization.sign = new Headers(init?.headers).get('Authorization');
        return buildResponse({
          signature: { algorithm: 'EdDSA', value: 'managed-signature' }
        });
      }
      if (url === `${BASE_URL}/v1/transactions`) {
        authorization.submit = new Headers(init?.headers).get('Authorization');
        transactionBody = JSON.parse((init?.body as string) || '{}') as Record<string, unknown>;
        return buildResponse({
          ...transactionBody,
          id: 'txn-operation',
          status: 'PENDING',
          createdAt: '2025-01-01T00:00:00Z',
          updatedAt: '2025-01-01T00:00:00Z'
        });
      }
      throw new Error(`unexpected fetch call to ${url}`);
    });

    const client = new OperonClient(
      createConfig({ baseUrl: BASE_URL, tokenProvider, fetchImpl })
    );
    const payload = { evidence: 'same principal' };

    await client.submitTransaction({
      correlationId: 'corr-operation',
      interactionId: 'int-operation',
      payload,
      activeTimeSeconds: 0,
      state: ' REVIEW ',
      stateId: ' state-1 ',
      stateLabel: ' Review '
    });

    expect(tokenProvider.token).toHaveBeenCalledTimes(3);
    expect(authorization).toEqual({
      sign: 'Bearer operation-token',
      submit: 'Bearer operation-token'
    });
    expect(transactionBody).toMatchObject({
      activeTimeSeconds: 0,
      state: 'REVIEW',
      stateId: 'state-1',
      stateLabel: 'Review'
    });
    expect(transactionBody?.payloadHash).toBe(
      createHash('sha256').update(JSON.stringify(payload)).digest('base64url')
    );
    expect(transactionBody).not.toHaveProperty('payloadData');
    expect(transactionBody).not.toHaveProperty('sourceCode');
    expect(transactionBody).not.toHaveProperty('interactionSourceCode');
    expect(transactionBody).not.toHaveProperty('sourceResourceType');
    expect(transactionBody).not.toHaveProperty('sourceResourceId');
    expect(transactionBody).not.toHaveProperty('roiClassification');
    expect(transactionBody).not.toHaveProperty('tags');
  });

  test('rejects missing DID on the current operation token before managed signing', async () => {
    const tokenProvider: TokenProvider = {
      token: vi
        .fn()
        .mockResolvedValueOnce({
          accessToken: 'initial-token',
          participantDid: 'did:example:stale',
          workstreamId: 'wstr-1'
        })
        .mockResolvedValueOnce({
          accessToken: 'catalog-token',
          participantDid: 'did:example:catalog',
          workstreamId: 'wstr-1'
        })
        .mockResolvedValueOnce({ accessToken: 'operation-token', workstreamId: 'wstr-1' })
    };
    let signCalls = 0;

    const fetchImpl = vi.fn(async (input: RequestInfo | URL) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url === `${BASE_URL}/v1/interactions`) {
        return buildResponse({
          data: [
            {
              id: 'int-stale-did',
              workstreamId: 'wstr-1',
              sourceParticipantId: 'part-1',
              targetParticipantId: 'part-2'
            }
          ]
        });
      }
      if (url === `${BASE_URL}/v1/participants`) {
        return buildResponse({
          data: [
            { id: 'part-1', did: 'did:example:source' },
            { id: 'part-2', did: 'did:example:target' }
          ]
        });
      }
      if (url === `${BASE_URL}/v1/dids/self/sign`) {
        signCalls += 1;
        return buildResponse({ signature: { algorithm: 'EdDSA', value: 'must-not-sign' } });
      }
      if (url === `${BASE_URL}/v1/transactions`) {
        return buildResponse({});
      }
      throw new Error(`unexpected fetch call to ${url}`);
    });

    const client = new OperonClient(
      createConfig({ baseUrl: BASE_URL, tokenProvider, fetchImpl })
    );

    await expect(
      client.submitTransaction({
        correlationId: 'corr-stale-did',
        interactionId: 'int-stale-did',
        payload: 'payload'
      })
    ).rejects.toEqual(
      expect.objectContaining<Partial<ValidationError>>({
        name: 'ValidationError',
        message: 'participant DID unavailable on access token'
      })
    );
    expect(signCalls).toBe(0);
  });

  test('uses provided signature when self signing disabled with channel alias', async () => {
    const fetchImpl = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url === TOKEN_URL) {
        return buildResponse({
          access_token: buildToken({}),
          token_type: 'Bearer',
          expires_in: 300
        });
      }
      if (url === `${BASE_URL}/v1/interactions`) {
        return buildResponse({
          data: [
            {
              id: 'int-manual',
              workstreamId: 'wstr-override',
              sourceParticipantId: 'part-1',
              targetParticipantId: 'part-2'
            }
          ]
        });
      }
      if (url === `${BASE_URL}/v1/participants`) {
        return buildResponse({
          data: [
            { id: 'part-1', did: 'did:example:src' },
            { id: 'part-2', did: 'did:example:dst' }
          ]
        });
      }
      if (url === `${BASE_URL}/v1/transactions`) {
        const body = JSON.parse((init?.body as string) || '{}');
        expect(body.workstreamId).toBe('wstr-override');
        return buildResponse({
          id: 'txn-456',
          correlationId: 'corr-2',
          workstreamId: 'wstr-override',
          interactionId: 'int-manual',
          sourceDid: 'did:example:src',
          targetDid: 'did:example:dst',
          signature: { algorithm: 'EdDSA', value: 'manual', keyId: 'did:example:src#keys-1' },
          payloadHash: body.payloadHash,
          status: 'PENDING',
          timestamp: '2025-01-01T00:00:00Z',
          createdAt: '2025-01-01T00:00:00Z',
          updatedAt: '2025-01-01T00:00:00Z'
        });
      }
      throw new Error(`unexpected fetch call to ${url}`);
    });

    const client = new OperonClient(
      createConfig({
        baseUrl: BASE_URL,
        tokenUrl: TOKEN_URL,
        clientId: 'client',
        clientSecret: 'secret',
        disableSelfSign: true,
        fetchImpl
      })
    );

    const result = await client.submitTransaction({
      correlationId: 'corr-2',
      channelId: 'wstr-override',
      interactionId: 'int-manual',
      sourceDid: 'did:example:src',
      targetDid: 'did:example:dst',
      payloadHash: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      signature: { algorithm: 'EdDSA', value: 'manual' }
    });

    expect(result.signature.value).toBe('manual');
    expect(result.workstreamId).toBe('wstr-override');
    expect(result.channelId).toBe('wstr-override');
    expect(fetchImpl).toHaveBeenCalledTimes(4);
    expect(
      fetchImpl.mock.calls.some(
        ([input]) =>
          (typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url) ===
          `${BASE_URL}/v1/dids/self/sign`
      )
    ).toBe(false);
  });

  test('rejects negative active time before initialization or any I/O', async () => {
    const tokenProvider: TokenProvider = {
      token: vi.fn().mockResolvedValue({
        accessToken: 'must-not-be-acquired',
        participantDid: 'did:example:source',
        workstreamId: 'wstr-1'
      })
    };
    const fetchImpl = vi.fn();

    const client = new OperonClient(
      createConfig({ baseUrl: BASE_URL, tokenProvider, fetchImpl })
    );

    await expect(
      client.submitTransaction({
        correlationId: 'corr-negative',
        interactionId: '',
        payload: 'payload',
        activeTimeSeconds: -1
      })
    ).rejects.toThrow('ActiveTimeSeconds cannot be negative');
    expect(tokenProvider.token).not.toHaveBeenCalled();
    expect(fetchImpl).not.toHaveBeenCalled();
  });

  test('preserves API status, code, and details from transaction errors', async () => {
    const tokenProvider: TokenProvider = {
      token: vi.fn().mockResolvedValue({
        accessToken: 'provider-token',
        participantDid: 'did:example:source',
        workstreamId: 'wstr-1'
      })
    };
    const fetchImpl = vi.fn(async (input: RequestInfo | URL) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url === `${BASE_URL}/v1/interactions`) {
        return buildResponse({
          data: [
            {
              id: 'int-error',
              workstreamId: 'wstr-1',
              sourceParticipantId: 'part-1',
              targetParticipantId: 'part-2'
            }
          ]
        });
      }
      if (url === `${BASE_URL}/v1/participants`) {
        return buildResponse({
          data: [
            { id: 'part-1', did: 'did:example:source' },
            { id: 'part-2', did: 'did:example:target' }
          ]
        });
      }
      if (url === `${BASE_URL}/v1/transactions`) {
        return buildResponse(
          { message: 'invalid transaction', code: 'INVALID_TRANSACTION', details: { field: 'state' } },
          422
        );
      }
      throw new Error(`unexpected fetch call to ${url}`);
    });
    const client = new OperonClient(
      createConfig({ baseUrl: BASE_URL, tokenProvider, fetchImpl, disableSelfSign: true })
    );

    let caught: unknown;
    try {
      await client.submitTransaction({
        correlationId: 'corr-error',
        interactionId: 'int-error',
        payload: 'payload',
        signature: { algorithm: 'EdDSA', value: 'manual' }
      });
    } catch (error) {
      caught = error;
    }

    expect(caught).toBeInstanceOf(ApiError);
    expect(caught).toMatchObject({
      status: 422,
      code: 'INVALID_TRANSACTION',
      details: { field: 'state' }
    });
  });

  test('generates and validates Operon signature headers', async () => {
    const payload = Buffer.from('{"demo":true}', 'utf-8');

    const fetchImpl = vi.fn(async (input: RequestInfo | URL) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;

      if (url === TOKEN_URL) {
        return buildResponse({
          access_token: buildToken({ participant_did: 'did:example:signer', workstream_id: 'wstr-sign' }),
          token_type: 'Bearer',
          expires_in: 300
        });
      }

      if (url === `${BASE_URL}/v1/dids/self/sign`) {
        return buildResponse({
          signature: {
            algorithm: 'ES256',
            value: 'signed-value',
            keyId: 'did:example:signer#keys-1'
          }
        });
      }

      if (url === `${BASE_URL}/v1/dids/did%3Aexample%3Asigner/signature/verify`) {
        return buildResponse({
          status: 'VALID',
          message: 'ok',
          did: 'did:example:signer',
          payloadHash: 'placeholder',
          algorithm: 'ES256',
          keyId: 'did:example:signer#keys-1'
        });
      }

      throw new Error(`unexpected fetch call to ${url}`);
    });

    const client = new OperonClient(
      createConfig({
        baseUrl: BASE_URL,
        tokenUrl: TOKEN_URL,
        clientId: 'client',
        clientSecret: 'secret',
        signingAlgorithm: 'ES256',
        fetchImpl
      })
    );

    const headers = await client.generateSignatureHeaders(payload);
    expect(headers[HEADER_OPERON_DID]).toBe('did:example:signer');
    expect(headers[HEADER_OPERON_PAYLOAD_HASH]).toMatch(/^[A-Za-z0-9_-]+$/);
    expect(headers[HEADER_OPERON_SIGNATURE]).toBe('signed-value');
    expect(headers[HEADER_OPERON_SIGNATURE_KEY]).toBe('did:example:signer#keys-1');
    expect(headers[HEADER_OPERON_SIGNATURE_ALGO]).toBe('ES256');

    const result = await client.validateSignatureHeaders(payload, headers);
    expect(result.status).toBe('VALID');
  });

  test('validateSignatureHeaders rejects payload hash mismatch', async () => {
    const fetchImpl = vi.fn(async (input: RequestInfo | URL) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url === TOKEN_URL) {
        return buildResponse({
          access_token: buildToken({ participant_did: 'did:example:signer' }),
          token_type: 'Bearer',
          expires_in: 300
        });
      }
      throw new Error(`unexpected fetch call to ${url}`);
    });

    const client = new OperonClient(
      createConfig({
        baseUrl: BASE_URL,
        tokenUrl: TOKEN_URL,
        clientId: 'client',
        clientSecret: 'secret',
        fetchImpl
      })
    );

    await expect(
      client.validateSignatureHeaders(Buffer.from('payload', 'utf-8'), {
        [HEADER_OPERON_DID]: 'did:example:signer',
        [HEADER_OPERON_PAYLOAD_HASH]: 'mismatch',
        [HEADER_OPERON_SIGNATURE]: 'sig',
        [HEADER_OPERON_SIGNATURE_KEY]: 'did:example:signer#keys-1',
        [HEADER_OPERON_SIGNATURE_ALGO]: 'EdDSA'
      })
    ).rejects.toThrow('payload hash mismatch');
  });

  test('getWorkstreamInteractions uses token-scoped workstream by default', async () => {
    const fetchImpl = vi.fn(async (input: RequestInfo | URL) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url === TOKEN_URL) {
        return buildResponse({
          access_token: buildToken({ participant_did: 'did:example:source', workstream_id: 'wstr-abc' }),
          token_type: 'Bearer',
          expires_in: 300
        });
      }
      if (url === `${BASE_URL}/v1/workstreams/wstr-abc/interactions`) {
        return buildResponse({
          interactions: [
            { id: 'int-1', workstreamId: 'wstr-abc', sourceCode: ' CLIENT-REVIEW ' },
            { id: 'int-2', workstreamId: 'wstr-abc' }
          ],
          totalCount: 2,
          page: 1,
          pageSize: 1000,
          hasMore: false
        });
      }
      throw new Error(`unexpected fetch call to ${url}`);
    });

    const client = new OperonClient(
      createConfig({
        baseUrl: BASE_URL,
        tokenUrl: TOKEN_URL,
        clientId: 'client',
        clientSecret: 'secret',
        fetchImpl
      })
    );

    const response = await client.getWorkstreamInteractions();
    expect(response.interactions).toHaveLength(2);
    expect(response.interactions[0].id).toBe('int-1');
    expect(response.interactions[0].sourceCode).toBe('CLIENT-REVIEW');
    expect(response.interactions[1].sourceCode).toBeUndefined();
    expect(findWorkstreamInteractionBySourceCode(response, 'client-review')?.id).toBe('int-1');
  });

  test('binds concurrent workstream-scoped requests to each returned token', async () => {
    const tokenProvider: TokenProvider = {
      token: vi
        .fn()
        .mockResolvedValueOnce({
          accessToken: 'initial-token',
          workstreamId: 'wstr-initial'
        })
        .mockResolvedValueOnce({
          accessToken: 'token-a',
          workstreamId: 'wstr-a'
        })
        .mockResolvedValueOnce({
          accessToken: 'token-b',
          workstreamId: 'wstr-b'
        })
    };
    const requestPathByBearer = new Map<string, string>();
    const fetchImpl = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const bearer = new Headers(init?.headers).get('Authorization') ?? '';
      requestPathByBearer.set(bearer, url);

      if (url.endsWith('/interactions')) {
        return buildResponse({ interactions: [] });
      }
      return buildResponse({ id: url.split('/').at(-1) });
    });
    const client = new OperonClient(
      createConfig({ baseUrl: BASE_URL, tokenProvider, fetchImpl })
    );
    await client.init();

    await Promise.all([client.getWorkstream(), client.getWorkstreamInteractions()]);

    expect(requestPathByBearer.get('Bearer token-a')).toBe(
      `${BASE_URL}/v1/workstreams/wstr-a`
    );
    expect(requestPathByBearer.get('Bearer token-b')).toBe(
      `${BASE_URL}/v1/workstreams/wstr-b/interactions`
    );
  });

  test('getWorkstream retains the full state catalog', async () => {
    const tokenProvider: TokenProvider = {
      token: vi.fn().mockResolvedValue({
        accessToken: 'provider-token',
        workstreamId: 'wstr-state'
      })
    };
    const fetchImpl = vi.fn(async (input: RequestInfo | URL) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url === `${BASE_URL}/v1/workstreams/wstr-state`) {
        return buildResponse({
          id: 'wstr-state',
          defaultStateId: 'state-1',
          states: [
            {
              id: 'state-1',
              name: 'Review',
              status: ' Active ',
              sourceCode: 'Clinical',
              slaClockStart: true,
              slaClockStop: false
            },
            {
              id: 'state-2',
              name: 'Closed',
              status: 'inactive',
              sourceCode: ' CLINICAL ',
              slaClockStart: false,
              slaClockStop: true
            }
          ]
        });
      }
      throw new Error(`unexpected fetch call to ${url}`);
    });
    const client = new OperonClient(
      createConfig({ baseUrl: BASE_URL, tokenProvider, fetchImpl })
    );

    const workstream = await client.getWorkstream();

    expect(workstream.defaultStateId).toBe('state-1');
    expect(workstream.states).toEqual([
      {
        id: 'state-1',
        name: 'Review',
        status: 'Active',
        sourceCode: 'Clinical',
        slaClockStart: true,
        slaClockStop: false
      },
      {
        id: 'state-2',
        name: 'Closed',
        status: 'inactive',
        sourceCode: 'CLINICAL',
        slaClockStart: false,
        slaClockStop: true
      }
    ]);
  });

  test('heartbeat forces token refresh when unauthorized', async () => {
    const heartbeatUrl = `${BASE_URL}/v2/session/heartbeat`;
    let tokenCounter = 0;
    let heartbeatCalls = 0;

    const fetchImpl = vi.fn(async (input: RequestInfo | URL) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;

      if (url === TOKEN_URL) {
        tokenCounter += 1;
        return buildResponse({
          access_token: `header.${Buffer.from(JSON.stringify({})).toString('base64url')}.${tokenCounter}`,
          token_type: 'Bearer',
          expires_in: 60
        });
      }

      if (url === heartbeatUrl) {
        heartbeatCalls += 1;
        const status = heartbeatCalls === 1 ? 401 : 200;
        return new Response('{}', { status, headers: { 'Content-Type': 'application/json' } });
      }

      return buildResponse({});
    });

    const client = new OperonClient(
      createConfig({
        baseUrl: BASE_URL,
        tokenUrl: TOKEN_URL,
        clientId: 'client',
        clientSecret: 'secret',
        fetchImpl,
        sessionHeartbeatIntervalMs: 25,
        sessionHeartbeatTimeoutMs: 200
      })
    );

    await client.init();
    await new Promise((resolve) => setTimeout(resolve, 60));
    await client.close();

    const heartbeatHits = fetchImpl.mock.calls.filter(
      ([input]) =>
        (typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url) ===
        heartbeatUrl
    );
    expect(heartbeatHits.length).toBeGreaterThanOrEqual(1);

    const tokenHits = fetchImpl.mock.calls.filter(
      ([input]) =>
        (typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url) ===
        TOKEN_URL
    );
    expect(tokenHits.length).toBeGreaterThanOrEqual(2);
  });

  test('heartbeat falls back to normal provider acquisition after 401 without immediate retry', async () => {
    const heartbeatUrl = `${BASE_URL}/v2/session/heartbeat`;
    let resolveRefresh!: () => void;
    const refreshed = new Promise<void>((resolve) => {
      resolveRefresh = resolve;
    });
    const tokenProvider: TokenProvider = {
      token: vi.fn(async () => {
        const call = vi.mocked(tokenProvider.token).mock.calls.length;
        if (call === 3) {
          resolveRefresh();
        }
        return {
          accessToken: `provider-token-${call}`,
          participantDid: 'did:example:heartbeat',
          workstreamId: 'wstr-heartbeat'
        };
      })
    };
    let heartbeatCalls = 0;
    let heartbeatFetchSignal: AbortSignal | null | undefined;
    const fetchImpl = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url === heartbeatUrl) {
        heartbeatCalls += 1;
        heartbeatFetchSignal = init?.signal;
        return buildResponse({}, 401);
      }
      throw new Error(`unexpected fetch call to ${url}`);
    });
    const client = new OperonClient(
      createConfig({
        baseUrl: BASE_URL,
        tokenProvider,
        fetchImpl,
        sessionHeartbeatIntervalMs: 10_000,
        sessionHeartbeatTimeoutMs: 200
      })
    );

    await client.init();
    await refreshed;
    await new Promise((resolve) => setTimeout(resolve, 0));
    await client.close();

    expect(tokenProvider.token).toHaveBeenCalledTimes(3);
    expect(heartbeatCalls).toBe(1);
    const acquisitionSignal = vi.mocked(tokenProvider.token).mock.calls[1][0];
    const refreshSignal = vi.mocked(tokenProvider.token).mock.calls[2][0];
    expect(acquisitionSignal).toBeInstanceOf(AbortSignal);
    expect(heartbeatFetchSignal).toBe(acquisitionSignal);
    expect(refreshSignal).toBe(acquisitionSignal);
  });

  test('heartbeat timeout cancels provider acquisition before HTTP transport', async () => {
    let tokenCalls = 0;
    let heartbeatSignal: AbortSignal | undefined;
    let resolveAcquisitionStarted!: () => void;
    const acquisitionStarted = new Promise<void>((resolve) => {
      resolveAcquisitionStarted = resolve;
    });
    const tokenProvider: TokenProvider = {
      token: vi.fn((signal?: AbortSignal) => {
        tokenCalls += 1;
        if (tokenCalls === 1) {
          return Promise.resolve({
            accessToken: 'initial-token',
            participantDid: 'did:example:heartbeat',
            workstreamId: 'wstr-heartbeat'
          });
        }

        heartbeatSignal = signal;
        resolveAcquisitionStarted();
        return new Promise((_resolve, reject) => {
          signal?.addEventListener(
            'abort',
            () => reject(new DOMException('heartbeat timed out', 'AbortError')),
            { once: true }
          );
        });
      })
    };
    const fetchImpl = vi.fn();
    const client = new OperonClient(
      createConfig({
        baseUrl: BASE_URL,
        tokenProvider,
        fetchImpl,
        sessionHeartbeatIntervalMs: 10_000,
        sessionHeartbeatTimeoutMs: 10
      })
    );

    await client.init();
    await acquisitionStarted;
    await new Promise((resolve) => setTimeout(resolve, 30));
    await client.close();

    expect(heartbeatSignal).toBeInstanceOf(AbortSignal);
    expect(heartbeatSignal?.aborted).toBe(true);
    expect(fetchImpl).not.toHaveBeenCalled();
  });
});
