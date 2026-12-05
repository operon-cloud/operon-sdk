package operon

import "time"

// ObservationSourceValue uses the source code as identity when one is available.
type ObservationSourceValue struct {
	SourceCode string `json:"sourceCode,omitempty"`
	SourceName string `json:"sourceName,omitempty"`
}

// ObservationActor identifies an actor or assignee in the source system.
type ObservationActor struct {
	ExternalID  string `json:"externalId"`
	DisplayName string `json:"displayName,omitempty"`
}

// ObservationEvent holds the common fields for an event in a source case history.
type ObservationEvent struct {
	SourceEventID     string            `json:"sourceEventId"`
	CaseCorrelationID string            `json:"caseCorrelationId"`
	OccurredAt        time.Time         `json:"occurredAt"`
	SourceSequence    *int64            `json:"sourceSequence,omitempty"`    // nil omits the source sequence.
	ActiveTimeSeconds *int64            `json:"activeTimeSeconds,omitempty"` // nil omits duration. A pointer to zero records zero seconds.
	Actor             *ObservationActor `json:"actor,omitempty"`
}

// MovementRequest records a case's movement into State.
type MovementRequest struct {
	ObservationEvent
	State         ObservationSourceValue  `json:"state"`
	PreviousState *ObservationSourceValue `json:"previousState,omitempty"`
	Reason        *ObservationSourceValue `json:"reason,omitempty"`
}

// AssignmentRequest requires an Assignee for AssignmentSet and omits it for AssignmentClear.
type AssignmentRequest struct {
	ObservationEvent
	Operation AssignmentOperation `json:"operation"`
	Assignee  *ObservationActor   `json:"assignee,omitempty"`
}

// DecisionRequest records a decision for a case.
type DecisionRequest struct {
	ObservationEvent
	Decision ObservationSourceValue  `json:"decision"`
	Reason   *ObservationSourceValue `json:"reason,omitempty"`
	State    *ObservationSourceValue `json:"state,omitempty"`
}

// ObservationReceipt tracks an observation from acceptance through publication or terminal failure.
type ObservationReceipt struct {
	ReceiptID         string            `json:"receiptId"`
	SourceEventID     string            `json:"sourceEventId"`
	CaseCorrelationID string            `json:"caseCorrelationId"`
	Status            ObservationStatus `json:"status"`
	AcceptedAt        time.Time         `json:"acceptedAt"`
	FailureCode       string            `json:"failureCode,omitempty"`
}

// ObservationCapabilities describes the workstream's effective capture and analytics settings.
type ObservationCapabilities struct {
	Movements   bool `json:"movements"`
	Assignments bool `json:"assignments"`
	Decisions   bool `json:"decisions"`
	Risks       bool `json:"risks"`
	SLATracking bool `json:"slaTracking"`
}

// ObservationCatalogEntry describes a source vocabulary value and its display label.
type ObservationCatalogEntry struct {
	ID           string `json:"id,omitempty"`
	SourceCode   string `json:"sourceCode,omitempty"`
	SourceName   string `json:"sourceName"`
	DisplayName  string `json:"displayName"`
	SourceSystem string `json:"sourceSystem,omitempty"`
	Status       string `json:"status,omitempty"`
}

// ObservationConfiguration contains capture settings and source vocabulary for a workstream.
type ObservationConfiguration struct {
	WorkstreamID    string                    `json:"workstreamId"`
	OperationMode   string                    `json:"operationMode"`
	Capabilities    ObservationCapabilities   `json:"capabilities"`
	States          []ObservationCatalogEntry `json:"states"`
	MovementReasons []ObservationCatalogEntry `json:"movementReasons"`
	DecisionTypes   []ObservationCatalogEntry `json:"decisionTypes"`
	DecisionReasons []ObservationCatalogEntry `json:"decisionReasons"`
	Systems         []ObservationCatalogEntry `json:"systems"`
}

// AssignmentOperation determines whether the event sets or clears an assignee.
type AssignmentOperation string

const (
	AssignmentSet   AssignmentOperation = "set"
	AssignmentClear AssignmentOperation = "clear"
)

// ObservationStatus is the publication status of a previously accepted event.
type ObservationStatus string

const (
	ObservationAccepted  ObservationStatus = "accepted"
	ObservationPublished ObservationStatus = "published"
	ObservationFailed    ObservationStatus = "failed"
)
