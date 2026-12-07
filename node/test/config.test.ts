import { describe, expect, test, vi } from 'vitest';

import {
  DEFAULT_BASE_URL,
  DEFAULT_HEARTBEAT_TIMEOUT_MS,
  DEFAULT_HTTP_TIMEOUT_MS,
  DEFAULT_TOKEN_LEEWAY_MS,
  DEFAULT_TOKEN_URL,
  createConfig
} from '../src/config.js';
import { DEFAULT_SIGNING_ALGORITHM } from '../src/types.js';

describe('createConfig', () => {
  test('accepts provider-only authentication without applying credential defaults', () => {
    const tokenProvider = {
      token: vi.fn().mockResolvedValue({ accessToken: 'opaque-token' })
    };
    const fetchImpl = vi.fn();

    const config = createConfig({ tokenProvider, fetchImpl });

    expect(config.tokenProvider).toBe(tokenProvider);
    expect(config.tokenUrl).toBeUndefined();
    expect(config.clientId).toBeUndefined();
    expect(config.clientSecret).toBeUndefined();
    expect(config.scope).toBeUndefined();
    expect(config.audience).toBeUndefined();
  });

  test('fills defaults and preserves optional overrides', () => {
    const config = createConfig({
      clientId: 'm2mc-123',
      clientSecret: 'secret'
    });

    expect(config.baseUrl).toBe(DEFAULT_BASE_URL);
    expect(config.tokenUrl).toBe(DEFAULT_TOKEN_URL);
    expect(config.httpTimeoutMs).toBe(DEFAULT_HTTP_TIMEOUT_MS);
    expect(config.signingAlgorithm).toBe(DEFAULT_SIGNING_ALGORITHM);
    expect(config.tokenLeewayMs).toBe(DEFAULT_TOKEN_LEEWAY_MS);
    expect(config.disableSelfSign).toBe(false);
    expect(typeof config.fetchImpl).toBe('function');
    expect(config.logger).toBeDefined();
    expect(config.sessionHeartbeatIntervalMs).toBe(0);
    expect(config.sessionHeartbeatTimeoutMs).toBe(0);
    expect(config.sessionHeartbeatUrl).toBeUndefined();
  });

  test('trims URLs and applies overrides', () => {
    const fetchImpl = async () => new Response('', { status: 200 });
    const config = createConfig({
      baseUrl: 'https://example.com/client-api/',
      tokenUrl: ' https://example.com/oauth/token ',
      clientId: 'client',
      clientSecret: 'secret',
      scope: 'transactions:write',
      audience: [' https://api.example.com '],
      httpTimeoutMs: 10_000,
      signingAlgorithm: 'ES256',
      disableSelfSign: true,
      tokenLeewayMs: 5_000,
      fetchImpl,
      sessionHeartbeatIntervalMs: 30_000,
      sessionHeartbeatTimeoutMs: 5_000,
      sessionHeartbeatUrl: ' https://internal.example/heartbeat/ '
    });

    expect(config.baseUrl).toBe('https://example.com/client-api');
    expect(config.tokenUrl).toBe('https://example.com/oauth/token');
    expect(config.scope).toBe('transactions:write');
    expect(config.audience).toEqual(['https://api.example.com']);
    expect(config.httpTimeoutMs).toBe(10_000);
    expect(config.signingAlgorithm).toBe('ES256');
    expect(config.disableSelfSign).toBe(true);
    expect(config.tokenLeewayMs).toBe(5_000);
    expect(config.fetchImpl).toBe(fetchImpl);
    expect(config.sessionHeartbeatIntervalMs).toBe(30_000);
    expect(config.sessionHeartbeatTimeoutMs).toBe(5_000);
    expect(config.sessionHeartbeatUrl).toBe('https://internal.example/heartbeat');
  });

  test('rejects no-auth and incomplete client credentials', () => {
    expect(() => createConfig({})).toThrow('clientId is required');
    expect(() => createConfig({ clientId: '', clientSecret: '' })).toThrow('clientId is required');
    expect(() => createConfig({ clientId: 'id', clientSecret: '' })).toThrow(
      'clientSecret is required'
    );
  });

  test.each([
    ['clientId', { clientId: 'client' }],
    ['clientSecret', { clientSecret: 'secret' }],
    ['tokenUrl', { tokenUrl: 'https://auth.example.com/token' }],
    ['scope', { scope: 'transactions:write' }],
    ['audience', { audience: ['client-api'] }],
    ['blank audience entry', { audience: [' '] }]
  ])('rejects provider mode mixed with %s', (_field, credentialSetting) => {
    const tokenProvider = {
      token: vi.fn().mockResolvedValue({ accessToken: 'opaque-token' })
    };

    expect(() => createConfig({ tokenProvider, ...credentialSetting })).toThrow(
      'tokenProvider cannot be used with client credential settings'
    );
  });

  test('derives heartbeat URL from base when enabled', () => {
    const config = createConfig({
      clientId: 'client',
      clientSecret: 'secret',
      baseUrl: 'https://example/base',
      sessionHeartbeatIntervalMs: 1_000
    });

    expect(config.sessionHeartbeatUrl).toBe('https://example/base/v2/session/heartbeat');
    expect(config.sessionHeartbeatTimeoutMs).toBe(DEFAULT_HEARTBEAT_TIMEOUT_MS);
  });

  test('rejects unsupported signing algorithm and negative heartbeat interval', () => {
    expect(() =>
      createConfig({
        clientId: 'client',
        clientSecret: 'secret',
        signingAlgorithm: 'RS256'
      })
    ).toThrow('unsupported signingAlgorithm RS256');

    expect(() =>
      createConfig({
        clientId: 'client',
        clientSecret: 'secret',
        sessionHeartbeatIntervalMs: -1
      })
    ).toThrow('sessionHeartbeatIntervalMs cannot be negative');
  });
});
