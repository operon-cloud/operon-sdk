use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ObservationSourceValue {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ObservationActor {
    pub external_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ObservationEvent {
    pub source_event_id: String,
    pub case_correlation_id: String,
    pub occurred_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_sequence: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_time_seconds: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor: Option<ObservationActor>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MovementRequest {
    #[serde(flatten)]
    pub event: ObservationEvent,
    pub state: ObservationSourceValue,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_state: Option<ObservationSourceValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<ObservationSourceValue>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AssignmentRequest {
    #[serde(flatten)]
    pub event: ObservationEvent,
    pub operation: AssignmentOperation,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assignee: Option<ObservationActor>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecisionRequest {
    #[serde(flatten)]
    pub event: ObservationEvent,
    pub decision: ObservationSourceValue,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<ObservationSourceValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<ObservationSourceValue>,
}

/// Common fields for flat Observation submissions.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FlatObservationEvent {
    #[serde(default, skip_serializing_if = "empty_event_id")]
    pub event_correlation_id: String,
    pub case_correlation_id: String,
    pub occurred_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor_resource_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_time_seconds: Option<i64>,
}

/// A Movement identified by a state code or catalog ID.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FlatMovementRequest {
    #[serde(flatten)]
    pub event: FlatObservationEvent,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub system_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub system_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub system_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason_name: Option<String>,
}

/// Independent queue and assignee changes. A set requires its corresponding Resource ID.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FlatAssignmentRequest {
    #[serde(flatten)]
    pub event: FlatObservationEvent,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub queue_operation: Option<AssignmentOperation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub queue_resource_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assignee_operation: Option<AssignmentOperation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assignee_resource_id: Option<String>,
}

/// A Decision identified by a code or catalog ID, optionally about a source-system item.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FlatDecisionRequest {
    #[serde(flatten)]
    pub event: FlatObservationEvent,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision_type_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub child_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub system_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub system_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub system_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason_name: Option<String>,
}

fn empty_event_id(value: &str) -> bool {
    value.is_empty()
}

/// Common fields for a reported workflow event.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkflowEvent {
    /// Stable source event ID. If omitted or empty, Operon generates one.
    #[serde(default, skip_serializing_if = "missing_event_id")]
    pub event_correlation_id: Option<String>,
    pub case_correlation_id: String,
    pub occurred_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor_resource_id: Option<String>,
    /// Actor identifier from the credential's source system.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor_external_id: Option<String>,
    /// Optional source display name. Requires an actor Resource ID or external ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_time_seconds: Option<i64>,
}

/// A Movement identified by a state code or catalog ID.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Movement {
    #[serde(flatten)]
    pub event: WorkflowEvent,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub system_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub system_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub system_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason_name: Option<String>,
}

/// Independent queue and assignee changes. A set requires a Resource ID or external ID.
/// A clear omits the IDs and name for that dimension. An omitted operation keeps the current value.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Assignment {
    #[serde(flatten)]
    pub event: WorkflowEvent,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub queue_operation: Option<AssignmentOperation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub queue_resource_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub queue_external_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub queue_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assignee_operation: Option<AssignmentOperation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assignee_resource_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assignee_external_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assignee_name: Option<String>,
}

/// A Decision identified by a code or catalog ID, optionally about a source-system item.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Decision {
    #[serde(flatten)]
    pub event: WorkflowEvent,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision_type_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub child_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub system_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub system_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub system_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason_name: Option<String>,
}

fn missing_event_id(value: &Option<String>) -> bool {
    value.as_deref().unwrap_or_default().is_empty()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ObservationReceipt {
    pub receipt_id: String,
    pub source_event_id: String,
    pub case_correlation_id: String,
    pub status: ObservationStatus,
    pub accepted_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure_code: Option<String>,
    /// The platform Case ID, when available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub case_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ObservationCapabilities {
    pub movements: bool,
    pub assignments: bool,
    pub decisions: bool,
    pub risks: bool,
    pub sla_tracking: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ObservationCatalogEntry {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_code: Option<String>,
    pub source_name: String,
    pub display_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_system: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ObservationSystemCatalogEntry {
    #[serde(flatten)]
    pub entry: ObservationCatalogEntry,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state_ids: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ObservationConfiguration {
    pub workstream_id: String,
    pub operation_mode: String,
    pub capabilities: ObservationCapabilities,
    pub states: Vec<ObservationCatalogEntry>,
    pub movement_reasons: Vec<ObservationCatalogEntry>,
    pub decision_types: Vec<ObservationCatalogEntry>,
    pub decision_reasons: Vec<ObservationCatalogEntry>,
    #[serde(default)]
    pub systems: Vec<ObservationSystemCatalogEntry>,
}

impl ObservationConfiguration {
    /// Resolves exact State IDs in this System's mapping order, skipping unknown IDs.
    pub fn states_for_system(&self, system_id: &str) -> Vec<&ObservationCatalogEntry> {
        states_for_system(&self.states, &self.systems, system_id)
    }
}

/// The Workstream name, capture settings and catalogs.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkstreamConfiguration {
    pub workstream_id: String,
    #[serde(default)]
    pub name: String,
    pub capabilities: ObservationCapabilities,
    pub states: Vec<ObservationCatalogEntry>,
    pub movement_reasons: Vec<ObservationCatalogEntry>,
    pub decision_types: Vec<ObservationCatalogEntry>,
    pub decision_reasons: Vec<ObservationCatalogEntry>,
    #[serde(default)]
    pub systems: Vec<ObservationSystemCatalogEntry>,
    #[serde(default)]
    pub resources: Vec<ObservationResource>,
}

impl WorkstreamConfiguration {
    /// Resolves exact State IDs in this System's mapping order, skipping unknown IDs.
    pub fn states_for_system(&self, system_id: &str) -> Vec<&ObservationCatalogEntry> {
        states_for_system(&self.states, &self.systems, system_id)
    }
}

impl From<WorkstreamConfiguration> for ObservationConfiguration {
    fn from(config: WorkstreamConfiguration) -> Self {
        Self {
            workstream_id: config.workstream_id,
            operation_mode: "observation".into(),
            capabilities: config.capabilities,
            states: config.states,
            movement_reasons: config.movement_reasons,
            decision_types: config.decision_types,
            decision_reasons: config.decision_reasons,
            systems: config.systems,
        }
    }
}

fn states_for_system<'a>(
    states: &'a [ObservationCatalogEntry],
    systems: &[ObservationSystemCatalogEntry],
    system_id: &str,
) -> Vec<&'a ObservationCatalogEntry> {
    if system_id.is_empty() {
        return Vec::new();
    }
    let Some(state_ids) = systems
        .iter()
        .find(|system| system.entry.id.as_deref() == Some(system_id))
        .and_then(|system| system.state_ids.as_deref())
        .filter(|ids| !ids.is_empty())
    else {
        return Vec::new();
    };
    let by_id: HashMap<_, _> = states
        .iter()
        .filter_map(|state| {
            let id = state.id.as_deref().filter(|id| !id.is_empty())?;
            Some((id, state))
        })
        .collect();
    state_ids
        .iter()
        .filter_map(|id| by_id.get(id.as_str()).copied())
        .collect()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ObservationResource {
    pub resource_id: String,
    pub external_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
}

/// The latest observed state, system, and ownership for a Case.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ObservationCaseSummary {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub correlation_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_known_state_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_known_state_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_known_state_label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub system_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub system_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub system_name: Option<String>,
    /// None means omitted, Some(None) means explicitly cleared, and Some(Some(id)) carries a Resource ID.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "case_resource_id"
    )]
    pub queue_resource_id: Option<Option<String>>,
    /// Uses the same three states as queue_resource_id.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "case_resource_id"
    )]
    pub assignee_resource_id: Option<Option<String>>,
    pub last_activity_at: DateTime<Utc>,
}

fn case_resource_id<'de, D>(deserializer: D) -> Result<Option<Option<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<String>::deserialize(deserializer).map(Some)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ObservationDecisionMetadata {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision_type_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision_reason_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision_reason_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision_reason_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_decision_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_decision_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_decision_reason_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_decision_reason_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub child_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_system: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_correlation_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_event_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_reference: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ObservationHistoryEvent {
    pub event_id: String,
    pub timestamp: DateTime<Utc>,
    pub r#type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeline_kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from_state_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to_state_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub movement_direction: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assignment_operation: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor_category: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor_external_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor_external_display_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor_external_source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assignee_external_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assignee_external_display_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assignee_external_source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision_metadata: Option<ObservationDecisionMetadata>,
    pub active_time_seconds: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_time_source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_minutes: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ObservationCaseStateSource {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ObservationCaseDetail {
    pub case_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub correlation_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_ref: Option<String>,
    #[serde(default)]
    pub current_state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_state_source: Option<ObservationCaseStateSource>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_state_since: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_touch_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub state_history: Vec<ObservationHistoryEvent>,
}

#[derive(Deserialize)]
pub(crate) struct ObservationResourcesResponse {
    #[serde(default)]
    pub resources: Vec<ObservationResource>,
}

#[derive(Deserialize)]
pub(crate) struct ObservationCasesResponse {
    #[serde(default)]
    pub cases: Vec<ObservationCaseSummary>,
}

#[derive(Deserialize)]
pub(crate) struct ObservationCaseHistoryResponse {
    pub case: ObservationCaseDetail,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AssignmentOperation {
    Set,
    Clear,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ObservationStatus {
    Accepted,
    Published,
    Failed,
}
