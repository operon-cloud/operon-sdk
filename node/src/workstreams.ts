import type {
  Workstream,
  WorkstreamInteraction,
  WorkstreamInteractionsResponse,
  WorkstreamState
} from './types.js';

export function decodeParticipantStateIds(value: unknown): string[] | undefined {
  return Array.isArray(value) && value.every((id) => typeof id === 'string') ? value : undefined;
}

export function decodeWorkstream(payload: Record<string, unknown>): Workstream {
  const states = Array.isArray(payload.states)
    ? payload.states
        .map((state) => decodeWorkstreamState(state))
        .filter((state): state is WorkstreamState => state !== undefined)
    : undefined;

  return {
    id: String(payload.id ?? ''),
    createdAt: toDateOrUndefined(payload.createdAt),
    updatedAt: toDateOrUndefined(payload.updatedAt),
    createdBy: asString(payload.createdBy),
    updatedBy: asString(payload.updatedBy),
    version: asNumber(payload.version),
    customerId: asString(payload.customerId),
    workspaceId: asString(payload.workspaceId),
    name: asString(payload.name),
    description: asString(payload.description),
    mode: asString(payload.mode),
    type: asString(payload.type),
    status: asString(payload.status),
    states,
    defaultStateId: asString(payload.defaultStateId),
    interactionIds: asStringArray(payload.interactionIds),
    hcsTestTopicId: asString(payload.hcsTestTopicId),
    hcsLiveTopicId: asString(payload.hcsLiveTopicId)
  };
}

export function findWorkstreamState(
  workstream: Workstream | undefined,
  id: string
): WorkstreamState | undefined {
  const needle = normalized(id);
  return needle
    ? workstream?.states?.find((state) => normalized(state.id) === needle)
    : undefined;
}

export function findWorkstreamStateByName(
  workstream: Workstream | undefined,
  name: string
): WorkstreamState | undefined {
  const needle = normalized(name);
  return needle
    ? workstream?.states?.find((state) => normalized(state.name) === needle)
    : undefined;
}

export function findWorkstreamStateBySourceCode(
  workstream: Workstream | undefined,
  sourceCode: string
): WorkstreamState | undefined {
  const needle = normalized(sourceCode);
  return needle
    ? workstream?.states?.find((state) => normalized(state.sourceCode) === needle)
    : undefined;
}

export function findWorkstreamInteractionBySourceCode(
  response: WorkstreamInteractionsResponse | undefined,
  sourceCode: string
): WorkstreamInteraction | undefined {
  const needle = normalized(sourceCode);
  return needle
    ? response?.interactions.find((interaction) => normalized(interaction.sourceCode) === needle)
    : undefined;
}

export function defaultWorkstreamState(
  workstream: Workstream | undefined
): WorkstreamState | undefined {
  return findWorkstreamState(workstream, workstream?.defaultStateId ?? '');
}

export function activeWorkstreamStates(workstream: Workstream | undefined): WorkstreamState[] {
  return (workstream?.states ?? [])
    .filter((state) => normalized(state.status) === 'active')
    .map((state) => ({ ...state }));
}

function decodeWorkstreamState(value: unknown): WorkstreamState | undefined {
  if (!value || typeof value !== 'object') {
    return undefined;
  }

  const state = value as Record<string, unknown>;
  const id = asString(state.id);
  const name = asString(state.name);
  if (!id || !name) {
    return undefined;
  }

  return {
    id,
    name,
    status: asString(state.status) ?? '',
    sourceCode: asString(state.sourceCode),
    slaClockStart: Boolean(state.slaClockStart),
    slaClockStop: Boolean(state.slaClockStop)
  };
}

function normalized(value: string | undefined): string {
  return value?.trim().toLowerCase() ?? '';
}

function toDateOrUndefined(value: unknown): Date | undefined {
  if (typeof value !== 'string' || !value.trim()) {
    return undefined;
  }
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? undefined : parsed;
}

function asString(value: unknown): string | undefined {
  if (typeof value !== 'string') {
    return undefined;
  }
  const trimmed = value.trim();
  return trimmed || undefined;
}

function asNumber(value: unknown): number | undefined {
  return typeof value === 'number' && Number.isFinite(value) ? value : undefined;
}

function asStringArray(value: unknown): string[] | undefined {
  if (!Array.isArray(value)) {
    return undefined;
  }
  const items = value
    .map((entry) => (typeof entry === 'string' ? entry.trim() : ''))
    .filter((entry) => entry.length > 0);
  return items.length > 0 ? items : undefined;
}
