export type ObservationSourceValue =
  | { sourceCode: string; sourceName?: string }
  | { sourceCode?: string; sourceName: string };

export interface ObservationActor {
  externalId: string;
  displayName?: string;
}

export interface ObservationEvent {
  sourceEventId: string;
  caseCorrelationId: string;
  occurredAt: string | Date;
  sourceSequence?: number | bigint;
  activeTimeSeconds?: number | bigint;
  actor?: ObservationActor;
}

export interface MovementRequest extends ObservationEvent {
  state: ObservationSourceValue;
  previousState?: ObservationSourceValue;
  reason?: ObservationSourceValue;
}

export type AssignmentRequest = ObservationEvent & (
  | { operation: 'set'; assignee: ObservationActor }
  | { operation: 'clear'; assignee?: never }
);

export interface DecisionRequest extends ObservationEvent {
  decision: ObservationSourceValue;
  reason?: ObservationSourceValue;
  state?: ObservationSourceValue;
}

export interface FlatObservationEvent {
  eventCorrelationId?: string;
  caseCorrelationId: string;
  occurredAt: string | Date;
  actorResourceId?: string;
  actorExternalId?: string;
  actorName?: string;
  activeTimeSeconds?: number | bigint;
}

interface FlatObservationVocabulary {
  systemCode?: string;
  systemId?: string;
  systemName?: string;
  reasonCode?: string;
  reasonId?: string;
  reasonName?: string;
}

export type FlatMovementRequest = FlatObservationEvent & FlatObservationVocabulary & {
  stateName?: string;
} & ({ stateCode: string; stateId?: string } | { stateCode?: string; stateId: string });

/** Supply either operation or both. A set requires a resource ID or an external ID. */
export interface FlatAssignmentRequest extends FlatObservationEvent {
  queueOperation?: 'set' | 'clear';
  queueResourceId?: string;
  queueExternalId?: string;
  queueName?: string;
  assigneeOperation?: 'set' | 'clear';
  assigneeResourceId?: string;
  assigneeExternalId?: string;
  assigneeName?: string;
}

export type FlatDecisionRequest = FlatObservationEvent & FlatObservationVocabulary & {
  decisionName?: string;
  childId?: string;
} & ({ decisionCode: string; decisionTypeId?: string } | { decisionCode?: string; decisionTypeId: string });

export type Movement = FlatMovementRequest;
export type Assignment = FlatAssignmentRequest;
export type Decision = FlatDecisionRequest;

export interface ObservationReceipt {
  receiptId: string;
  sourceEventId: string;
  caseCorrelationId: string;
  status: 'accepted' | 'published' | 'failed';
  acceptedAt: string;
  failureCode?: string;
  caseId?: string;
}

export type Receipt = ObservationReceipt;

export interface ObservationCapabilities {
  movements: boolean;
  assignments: boolean;
  decisions: boolean;
  risks: boolean;
  slaTracking: boolean;
}

export interface ObservationCatalogEntry {
  id?: string;
  sourceCode?: string;
  sourceName: string;
  displayName: string;
  sourceSystem?: string;
  status?: string;
}

export interface ObservationSystemCatalogEntry extends ObservationCatalogEntry {
  stateIds?: string[];
}

export interface ObservationConfiguration {
  workstreamId: string;
  operationMode: string;
  capabilities: ObservationCapabilities;
  states: ObservationCatalogEntry[];
  movementReasons: ObservationCatalogEntry[];
  decisionTypes: ObservationCatalogEntry[];
  decisionReasons: ObservationCatalogEntry[];
  systems?: ObservationSystemCatalogEntry[];
}

export interface WorkstreamConfiguration extends Omit<ObservationConfiguration, 'operationMode'> {
  name: string;
  systems: ObservationSystemCatalogEntry[];
  resources: ObservationResource[];
}

/** Resolves a System's state IDs against the same configuration in mapping order. */
export function statesForSystem(
  configuration: Pick<ObservationConfiguration, 'states' | 'systems'>,
  systemId: string
): ObservationCatalogEntry[] {
  const stateIds = configuration.systems?.find((system) => systemId && system.id === systemId)?.stateIds;
  if (!stateIds?.length) return [];

  const byId = new Map<string, ObservationCatalogEntry>();
  for (const state of configuration.states) {
    if (state.id) byId.set(state.id, state);
  }
  return stateIds.flatMap((id) => {
    const state = byId.get(id);
    return state ? [state] : [];
  });
}

export interface ObservationResource {
  resourceId: string;
  externalId: string;
  externalSource?: string;
  displayName?: string;
}

export interface ObservationCaseSummary {
  id: string;
  correlationId?: string;
  state?: string;
  lastKnownStateId?: string;
  lastKnownStateCode?: string;
  lastKnownStateLabel?: string;
  systemId?: string;
  systemCode?: string;
  systemName?: string;
  /** Null means explicitly cleared. Omission means no ID is known. */
  queueResourceId?: string | null;
  assigneeResourceId?: string | null;
  lastActivityAt: string;
}

export interface ObservationDecisionMetadata {
  kind?: string;
  decisionTypeId?: string;
  decisionReasonId?: string;
  decisionCode?: string;
  decisionName?: string;
  decisionReasonCode?: string;
  decisionReasonName?: string;
  previousDecisionCode?: string;
  previousDecisionName?: string;
  previousDecisionReasonCode?: string;
  previousDecisionReasonName?: string;
  stateId?: string;
  stateCode?: string;
  stateName?: string;
  childId?: string;
  sourceSystem?: string;
  eventCorrelationId?: string;
  sourceEventId?: string;
  sourceReference?: string;
}

export interface ObservationHistoryEvent {
  eventId: string;
  timestamp: string;
  type: string;
  timelineKind?: string;
  description?: string;
  state?: string;
  stateKey?: string;
  previousState?: string;
  fromStateId?: string;
  toStateId?: string;
  movementDirection?: string;
  assignmentOperation?: 'set' | 'clear';
  actor?: string;
  actorType?: string;
  actorCategory?: string;
  actorExternalId?: string;
  actorExternalDisplayName?: string;
  actorExternalSource?: string;
  assigneeExternalId?: string;
  assigneeExternalDisplayName?: string;
  assigneeExternalSource?: string;
  decisionType?: string;
  decisionMetadata?: ObservationDecisionMetadata;
  activeTimeSeconds?: number | null;
  activeTimeSource?: string;
  durationMinutes?: number;
}

export interface ObservationCaseStateSource {
  id?: string;
  sourceCode?: string;
  sourceName?: string;
}

export interface ObservationCaseDetail {
  caseId: string;
  correlationId?: string;
  externalRef?: string;
  currentState: string;
  currentStateSource?: ObservationCaseStateSource;
  currentStateSince?: string;
  createdAt: string;
  lastTouchAt: string;
  stateHistory: ObservationHistoryEvent[];
}
