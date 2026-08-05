import type { AccessToken } from '../types.js';

import { decodeTokenClaims } from './claims.js';

export interface TokenProvider {
  token(signal?: AbortSignal): Promise<AccessToken>;
  forceRefresh?(signal?: AbortSignal): Promise<AccessToken>;
}

export function normalizeProviderToken(input: AccessToken): AccessToken {
  const accessToken = input.accessToken?.trim();
  if (!accessToken) {
    throw new Error('token provider returned empty access token');
  }

  const claims = decodeTokenClaims(accessToken);
  const normalized: AccessToken = { accessToken };
  const scalar = (value: string | undefined, fallback: string | undefined) =>
    value?.trim() || fallback?.trim() || undefined;
  const list = (
    value: string[] | null | undefined,
    fallback: string[] | undefined,
  ): string[] | undefined => {
    const selected = value == null ? fallback : value;
    return selected?.map((entry) => entry.trim()).filter(Boolean);
  };

  const workstreamId = scalar(
    input.workstreamId,
    scalar(input.channelId, claims.workstreamId),
  );
  assign(normalized, 'participantDid', scalar(input.participantDid, claims.participantDid));
  assign(normalized, 'participantId', scalar(input.participantId, claims.participantId));
  assign(normalized, 'participantName', scalar(input.participantName, claims.participantName));
  assign(normalized, 'workstreamId', workstreamId);
  assign(normalized, 'channelId', workstreamId);
  assign(normalized, 'workspaceId', scalar(input.workspaceId, claims.workspaceId));
  assign(normalized, 'customerId', scalar(input.customerId, claims.customerId));
  assign(normalized, 'email', scalar(input.email, claims.email));
  assign(normalized, 'name', scalar(input.name, claims.name));
  assign(normalized, 'tenantIds', list(input.tenantIds, claims.tenantIds));
  assign(normalized, 'roles', list(input.roles, claims.roles));
  assign(normalized, 'memberId', scalar(input.memberId, claims.memberId));
  assign(normalized, 'sessionId', scalar(input.sessionId, claims.sessionId));
  assign(normalized, 'orgId', scalar(input.orgId, claims.orgId));
  assign(normalized, 'clientId', scalar(input.clientId, claims.clientId));
  assign(normalized, 'authorizedParty', scalar(input.authorizedParty, claims.authorizedParty));

  if (input.expiresAt !== undefined) {
    normalized.expiresAt = input.expiresAt;
    normalized.expiresAtUnix = Math.floor(input.expiresAt.getTime() / 1000);
  } else {
    const expiresAtUnix = input.expiresAtUnix ?? claims.expiresAtUnix;
    if (expiresAtUnix !== undefined) {
      normalized.expiresAtUnix = expiresAtUnix;
      normalized.expiresAt = new Date(expiresAtUnix * 1000);
    }
  }

  return normalized;
}

export class InjectedTokenManager {
  constructor(private readonly provider: TokenProvider) {}

  async token(signal?: AbortSignal): Promise<AccessToken> {
    return normalizeProviderToken(await this.provider.token(signal));
  }

  async forceRefresh(signal?: AbortSignal): Promise<AccessToken> {
    const token = this.provider.forceRefresh
      ? await this.provider.forceRefresh(signal)
      : await this.provider.token(signal);
    return normalizeProviderToken(token);
  }

  clear(): void {
    // Injected providers own their cache lifecycle.
  }
}

function assign<K extends keyof AccessToken>(
  target: AccessToken,
  key: K,
  value: AccessToken[K] | undefined,
): void {
  if (value !== undefined) {
    target[key] = value;
  }
}
