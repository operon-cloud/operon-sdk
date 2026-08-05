import { describe, expect, test } from 'vitest';

import { normalizeProviderToken } from '../src/auth/provider.js';

function buildToken(claims: Record<string, unknown>): string {
  return `header.${Buffer.from(JSON.stringify(claims)).toString('base64url')}.sig`;
}

describe('normalizeProviderToken', () => {
  test('rejects blank access tokens', () => {
    expect(() => normalizeProviderToken({ accessToken: '   ' })).toThrow(
      'token provider returned empty access token'
    );
  });

  test('uses JWT metadata and expiration when provider fields are absent', () => {
    const exp = 1_800_000_000;
    const accessToken = buildToken({
      participant_did: 'did:jwt:participant',
      participant_id: 'participant-jwt',
      participant_name: 'JWT Participant',
      workstream_id: 'workstream-jwt',
      channel_id: 'channel-legacy',
      workspace_id: 'workspace-jwt',
      customer_id: 'customer-jwt',
      email: 'jwt@example.com',
      name: 'JWT Name',
      tenant_ids: [' tenant-a ', '', 'tenant-b'],
      roles: [' reviewer ', ''],
      member_id: 'member-jwt',
      session_id: 'session-jwt',
      org_id: 'org-jwt',
      client_id: 'client-jwt',
      azp: 'authorized-jwt',
      exp
    });

    const token = normalizeProviderToken({ accessToken });

    expect(token).toMatchObject({
      accessToken,
      participantDid: 'did:jwt:participant',
      participantId: 'participant-jwt',
      participantName: 'JWT Participant',
      workstreamId: 'workstream-jwt',
      channelId: 'workstream-jwt',
      workspaceId: 'workspace-jwt',
      customerId: 'customer-jwt',
      email: 'jwt@example.com',
      name: 'JWT Name',
      tenantIds: ['tenant-a', 'tenant-b'],
      roles: ['reviewer'],
      memberId: 'member-jwt',
      sessionId: 'session-jwt',
      orgId: 'org-jwt',
      clientId: 'client-jwt',
      authorizedParty: 'authorized-jwt',
      expiresAtUnix: exp
    });
    expect(token.expiresAt?.toISOString()).toBe(new Date(exp * 1000).toISOString());
  });

  test('prefers explicit scalars and expiration while trimming values', () => {
    const jwtExpiration = 1_800_000_000;
    const explicitExpiration = new Date('2030-01-02T03:04:05.000Z');
    const accessToken = buildToken({
      participant_did: 'did:jwt:participant',
      participant_name: 'JWT Participant',
      workstream_id: 'workstream-jwt',
      exp: jwtExpiration
    });

    const token = normalizeProviderToken({
      accessToken: ` ${accessToken} `,
      participantDid: ' did:provider:participant ',
      participantName: ' Provider Participant ',
      workstreamId: ' workstream-provider ',
      expiresAt: explicitExpiration
    });

    expect(token.accessToken).toBe(accessToken);
    expect(token.participantDid).toBe('did:provider:participant');
    expect(token.participantName).toBe('Provider Participant');
    expect(token.workstreamId).toBe('workstream-provider');
    expect(token.channelId).toBe('workstream-provider');
    expect(token.expiresAt).toBe(explicitExpiration);
    expect(token.expiresAtUnix).toBe(Math.floor(explicitExpiration.getTime() / 1000));
  });

  test('distinguishes explicit empty collections from absent collections', () => {
    const accessToken = buildToken({
      roles: ['jwt-role'],
      tenant_ids: ['jwt-tenant']
    });

    expect(normalizeProviderToken({ accessToken, roles: [], tenantIds: [] })).toMatchObject({
      roles: [],
      tenantIds: []
    });
    expect(normalizeProviderToken({ accessToken })).toMatchObject({
      roles: ['jwt-role'],
      tenantIds: ['jwt-tenant']
    });
    expect(
      normalizeProviderToken({
        accessToken,
        roles: [' provider-role ', ''],
        tenantIds: [' provider-tenant ', '']
      })
    ).toMatchObject({
      roles: ['provider-role'],
      tenantIds: ['provider-tenant']
    });
  });

  test('keeps opaque non-JWT access tokens usable without metadata', () => {
    expect(normalizeProviderToken({ accessToken: ' opaque-token ' })).toEqual({
      accessToken: 'opaque-token'
    });
  });
});
