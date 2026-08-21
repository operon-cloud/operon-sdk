import { describe, expect, test } from 'vitest';

import { findWorkstreamInteractionBySourceCode } from '../src/index.js';
import type { WorkstreamInteractionsResponse } from '../src/types.js';

const response: WorkstreamInteractionsResponse = {
  interactions: [
    { id: 'missing', workstreamId: 'wstr-1' },
    { id: 'active', workstreamId: 'wstr-1', status: 'active', sourceCode: 'ACTIVE' },
    { id: 'inactive-first', workstreamId: 'wstr-1', status: 'inactive', sourceCode: ' review ' },
    { id: 'archived-duplicate', workstreamId: 'wstr-1', status: 'archived', sourceCode: 'REVIEW' },
    { id: 'archived-distinct', workstreamId: 'wstr-1', status: 'archived', sourceCode: 'CLOSED' },
    { id: 'status-missing', workstreamId: 'wstr-1', sourceCode: 'NO-STATUS' },
    { id: 'future-status', workstreamId: 'wstr-1', status: 'future', sourceCode: 'FUTURE' },
    { id: 'whitespace', workstreamId: 'wstr-1', status: 'active', sourceCode: '   ' },
    { id: 'empty', workstreamId: 'wstr-1', status: 'active', sourceCode: '' }
  ],
  totalCount: 9,
  page: 1,
  pageSize: 1000,
  hasMore: false
};

describe('findWorkstreamInteractionBySourceCode', () => {
  test('finds the first normalized response-order match without filtering statuses', () => {
    expect(findWorkstreamInteractionBySourceCode(response, 'active')?.id).toBe('active');
    expect(findWorkstreamInteractionBySourceCode(response, ' review ')?.id).toBe('inactive-first');
    expect(findWorkstreamInteractionBySourceCode(response, 'closed')?.id).toBe('archived-distinct');
    expect(findWorkstreamInteractionBySourceCode(response, 'no-status')?.id).toBe('status-missing');
    expect(findWorkstreamInteractionBySourceCode(response, 'future')?.id).toBe('future-status');
  });

  test('returns no result for unavailable responses, blank values, and unknown source codes', () => {
    expect(findWorkstreamInteractionBySourceCode(undefined, 'review')).toBeUndefined();
    expect(
      findWorkstreamInteractionBySourceCode({ ...response, interactions: [] }, 'review')
    ).toBeUndefined();
    expect(findWorkstreamInteractionBySourceCode(response, '')).toBeUndefined();
    expect(findWorkstreamInteractionBySourceCode(response, '   ')).toBeUndefined();
    expect(findWorkstreamInteractionBySourceCode(response, 'unknown')).toBeUndefined();
    expect(findWorkstreamInteractionBySourceCode(response, 'whitespace')).toBeUndefined();
  });

  test('does not mutate the response or its interactions', () => {
    const before = structuredClone(response);

    findWorkstreamInteractionBySourceCode(response, 'review');

    expect(response).toEqual(before);
  });
});
