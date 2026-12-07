"""Workstream Observation requests, receipts, and configuration."""

from typing import Literal, Optional

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field
from pydantic.alias_generators import to_camel


class _ObservationModel(BaseModel):
    model_config = ConfigDict(alias_generator=to_camel, populate_by_name=True)


class ObservationSourceValue(_ObservationModel):
    source_code: Optional[str] = None
    source_name: Optional[str] = None


class ObservationActor(_ObservationModel):
    external_id: str
    display_name: Optional[str] = None


class ObservationEvent(_ObservationModel):
    source_event_id: str
    case_correlation_id: str
    occurred_at: AwareDatetime
    source_sequence: Optional[int] = None
    active_time_seconds: Optional[int] = None
    actor: Optional[ObservationActor] = None


class MovementRequest(ObservationEvent):
    state: ObservationSourceValue
    previous_state: Optional[ObservationSourceValue] = None
    reason: Optional[ObservationSourceValue] = None


class AssignmentRequest(ObservationEvent):
    operation: Literal["set", "clear"]
    assignee: Optional[ObservationActor] = None


class DecisionRequest(ObservationEvent):
    decision: ObservationSourceValue
    reason: Optional[ObservationSourceValue] = None
    state: Optional[ObservationSourceValue] = None


class FlatObservationEvent(_ObservationModel):
    event_correlation_id: Optional[str] = None
    case_correlation_id: str
    occurred_at: AwareDatetime
    actor_resource_id: Optional[str] = None
    actor_external_id: Optional[str] = None
    actor_name: Optional[str] = None
    active_time_seconds: Optional[int] = None


class FlatMovementRequest(FlatObservationEvent):
    state_code: Optional[str] = None
    state_id: Optional[str] = None
    state_name: Optional[str] = None
    system_code: Optional[str] = None
    system_id: Optional[str] = None
    system_name: Optional[str] = None
    reason_code: Optional[str] = None
    reason_id: Optional[str] = None
    reason_name: Optional[str] = None


class FlatAssignmentRequest(FlatObservationEvent):
    queue_operation: Optional[Literal["set", "clear"]] = None
    queue_resource_id: Optional[str] = None
    queue_external_id: Optional[str] = None
    queue_name: Optional[str] = None
    assignee_operation: Optional[Literal["set", "clear"]] = None
    assignee_resource_id: Optional[str] = None
    assignee_external_id: Optional[str] = None
    assignee_name: Optional[str] = None


class FlatDecisionRequest(FlatObservationEvent):
    decision_code: Optional[str] = None
    decision_type_id: Optional[str] = None
    decision_name: Optional[str] = None
    system_code: Optional[str] = None
    system_id: Optional[str] = None
    system_name: Optional[str] = None
    reason_code: Optional[str] = None
    reason_id: Optional[str] = None
    reason_name: Optional[str] = None
    child_id: Optional[str] = None


Movement = FlatMovementRequest
Assignment = FlatAssignmentRequest
Decision = FlatDecisionRequest


class ObservationReceipt(_ObservationModel):
    receipt_id: str
    source_event_id: str
    case_correlation_id: str
    status: Literal["accepted", "published", "failed"]
    accepted_at: AwareDatetime
    failure_code: Optional[str] = None
    case_id: Optional[str] = None


Receipt = ObservationReceipt


class ObservationCapabilities(_ObservationModel):
    movements: bool
    assignments: bool
    decisions: bool
    risks: bool
    sla_tracking: bool


class ObservationCatalogEntry(_ObservationModel):
    id: Optional[str] = None
    source_code: Optional[str] = None
    source_name: str
    display_name: str
    source_system: Optional[str] = None
    status: Optional[str] = None


class ObservationSystemCatalogEntry(ObservationCatalogEntry):
    state_ids: Optional[list[str]] = None


class _ConfigurationCatalogs(_ObservationModel):
    workstream_id: str
    capabilities: ObservationCapabilities
    states: list[ObservationCatalogEntry]
    movement_reasons: list[ObservationCatalogEntry]
    decision_types: list[ObservationCatalogEntry]
    decision_reasons: list[ObservationCatalogEntry]
    systems: list[ObservationSystemCatalogEntry] = Field(default_factory=list)

    def states_for_system(self, system_id: str) -> list[ObservationCatalogEntry]:
        """Resolve mapped states in System order, skipping unknown State IDs."""
        if not system_id:
            return []
        system = next((entry for entry in self.systems if entry.id == system_id), None)
        if system is None or not system.state_ids:
            return []
        by_id = {state.id: state for state in self.states if state.id}
        return [by_id[state_id] for state_id in system.state_ids if state_id in by_id]


class ObservationResource(_ObservationModel):
    resource_id: str
    external_id: str
    external_source: Optional[str] = None
    display_name: Optional[str] = None


class ObservationConfiguration(_ConfigurationCatalogs):
    operation_mode: str


class WorkstreamConfiguration(_ConfigurationCatalogs):
    name: str
    resources: list[ObservationResource]


class ObservationCaseSummary(_ObservationModel):
    """Check model_fields_set to distinguish omitted resource fields from an explicit clear."""

    id: str
    correlation_id: Optional[str] = None
    state: Optional[str] = None
    last_known_state_id: Optional[str] = None
    last_known_state_code: Optional[str] = None
    last_known_state_label: Optional[str] = None
    system_id: Optional[str] = None
    system_code: Optional[str] = None
    system_name: Optional[str] = None
    queue_resource_id: Optional[str] = None
    assignee_resource_id: Optional[str] = None
    last_activity_at: AwareDatetime


class ObservationDecisionMetadata(_ObservationModel):
    kind: Optional[str] = None
    decision_type_id: Optional[str] = None
    decision_reason_id: Optional[str] = None
    decision_code: Optional[str] = None
    decision_name: Optional[str] = None
    decision_reason_code: Optional[str] = None
    decision_reason_name: Optional[str] = None
    previous_decision_code: Optional[str] = None
    previous_decision_name: Optional[str] = None
    previous_decision_reason_code: Optional[str] = None
    previous_decision_reason_name: Optional[str] = None
    state_id: Optional[str] = None
    state_code: Optional[str] = None
    state_name: Optional[str] = None
    child_id: Optional[str] = None
    source_system: Optional[str] = None
    event_correlation_id: Optional[str] = None
    source_event_id: Optional[str] = None
    source_reference: Optional[str] = None


class ObservationHistoryEvent(_ObservationModel):
    event_id: str
    timestamp: AwareDatetime
    type: str
    timeline_kind: Optional[str] = None
    description: Optional[str] = None
    state: Optional[str] = None
    state_key: Optional[str] = None
    previous_state: Optional[str] = None
    from_state_id: Optional[str] = None
    to_state_id: Optional[str] = None
    movement_direction: Optional[str] = None
    assignment_operation: Optional[str] = None
    actor: Optional[str] = None
    actor_type: Optional[str] = None
    actor_category: Optional[str] = None
    actor_external_id: Optional[str] = None
    actor_external_display_name: Optional[str] = None
    actor_external_source: Optional[str] = None
    assignee_external_id: Optional[str] = None
    assignee_external_display_name: Optional[str] = None
    assignee_external_source: Optional[str] = None
    decision_type: Optional[str] = None
    decision_metadata: Optional[ObservationDecisionMetadata] = None
    active_time_seconds: Optional[int] = None
    active_time_source: Optional[str] = None
    duration_minutes: Optional[float] = None


class ObservationCaseStateSource(ObservationSourceValue):
    id: Optional[str] = None


class ObservationCaseDetail(_ObservationModel):
    case_id: str
    correlation_id: Optional[str] = None
    external_ref: Optional[str] = None
    current_state: Optional[str] = None
    current_state_source: Optional[ObservationCaseStateSource] = None
    current_state_since: Optional[AwareDatetime] = None
    created_at: Optional[AwareDatetime] = None
    last_touch_at: Optional[AwareDatetime] = None
    state_history: list[ObservationHistoryEvent]


class _ObservationResourcesResponse(_ObservationModel):
    resources: list[ObservationResource]


class _ObservationCasesResponse(_ObservationModel):
    cases: list[ObservationCaseSummary]


class _ObservationCaseHistoryResponse(_ObservationModel):
    case: ObservationCaseDetail
