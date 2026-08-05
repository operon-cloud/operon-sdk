import { describe, expect, test, vi } from 'vitest';

import {
  activeWorkstreamStates,
  defaultWorkstreamState,
  findWorkstreamState,
  findWorkstreamStateByName,
  findWorkstreamStateBySourceCode
} from '../src/workstreams.js';
import type { Workstream } from '../src/types.js';

const workstream: Workstream = {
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
};

describe('Workstream state helpers', () => {
  test('finds the first normalized ID, name, and source-code match', () => {
    expect(findWorkstreamState(workstream, ' STATE-1 ')?.id).toBe('state-1');
    expect(findWorkstreamStateByName(workstream, ' review ')?.name).toBe('Review');
    expect(findWorkstreamStateBySourceCode(workstream, ' clinical ')?.id).toBe('state-1');
  });

  test('returns no result for blank or missing lookup values', () => {
    expect(findWorkstreamState(workstream, ' ')).toBeUndefined();
    expect(findWorkstreamState(workstream, 'missing')).toBeUndefined();
    expect(findWorkstreamStateByName(undefined, 'Review')).toBeUndefined();
    expect(findWorkstreamStateBySourceCode(workstream, '')).toBeUndefined();
  });

  test('resolves only the configured default state', () => {
    expect(defaultWorkstreamState(workstream)?.id).toBe('state-1');
    expect(defaultWorkstreamState({ ...workstream, defaultStateId: 'missing' })).toBeUndefined();
    expect(defaultWorkstreamState({ ...workstream, defaultStateId: undefined })).toBeUndefined();
  });

  test('returns active states in API order without exposing mutable state storage', () => {
    const active = activeWorkstreamStates(workstream);

    expect(active.map((state) => state.id)).toEqual(['state-1']);
    active[0].name = 'Mutated';
    active.push({
      id: 'state-added',
      name: 'Added',
      status: 'active',
      slaClockStart: false,
      slaClockStop: false
    });

    expect(workstream.states?.map((state) => state.id)).toEqual(['state-1', 'state-2']);
    expect(workstream.states?.[0].name).toBe('Review');
  });

  test('matches identifiers and uppercase ACTIVE without locale-sensitive folding', () => {
    const localeLowerCase = vi
      .spyOn(String.prototype, 'toLocaleLowerCase')
      .mockImplementation(() => {
        throw new Error('locale-sensitive folding must not be used');
      });
    const uppercaseWorkstream: Workstream = {
      id: 'WSTR-UPPER',
      defaultStateId: 'STATE-UPPER',
      states: [
        {
          id: 'STATE-UPPER',
          name: 'REVIEW',
          status: 'ACTIVE',
          sourceCode: 'CLINICAL',
          slaClockStart: true,
          slaClockStop: false
        }
      ]
    };

    try {
      expect(findWorkstreamState(uppercaseWorkstream, 'state-upper')?.id).toBe('STATE-UPPER');
      expect(findWorkstreamStateByName(uppercaseWorkstream, 'review')?.id).toBe('STATE-UPPER');
      expect(findWorkstreamStateBySourceCode(uppercaseWorkstream, 'clinical')?.id).toBe(
        'STATE-UPPER'
      );
      expect(defaultWorkstreamState(uppercaseWorkstream)?.id).toBe('STATE-UPPER');
      expect(activeWorkstreamStates(uppercaseWorkstream).map((state) => state.id)).toEqual([
        'STATE-UPPER'
      ]);
    } finally {
      localeLowerCase.mockRestore();
    }
  });
});
