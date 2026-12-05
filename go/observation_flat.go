package operon

import (
	"context"
	"net/http"
	"time"
)

// FlatObservationEvent holds the common fields for an event in a source case history.
type FlatObservationEvent struct {
	EventCorrelationID string    `json:"eventCorrelationId"`
	CaseCorrelationID  string    `json:"caseCorrelationId"`
	OccurredAt         time.Time `json:"occurredAt"`
	ActorResourceID    string    `json:"actorResourceId,omitempty"`
	ActiveTimeSeconds  *int64    `json:"activeTimeSeconds,omitempty"` // nil omits duration. A pointer to zero records zero seconds.
}

// FlatMovementRequest records a destination state identified by StateCode or StateID.
type FlatMovementRequest struct {
	FlatObservationEvent
	StateCode  string `json:"stateCode,omitempty"`
	StateID    string `json:"stateId,omitempty"`
	StateName  string `json:"stateName,omitempty"`
	SystemCode string `json:"systemCode,omitempty"`
	SystemID   string `json:"systemId,omitempty"`
	SystemName string `json:"systemName,omitempty"`
	ReasonCode string `json:"reasonCode,omitempty"`
	ReasonID   string `json:"reasonId,omitempty"`
	ReasonName string `json:"reasonName,omitempty"`
}

// FlatAssignmentRequest changes the queue, assignee, or both.
// Supply the corresponding resource ID for AssignmentSet and omit it for AssignmentClear.
// Leaving either operation empty leaves that dimension unchanged.
type FlatAssignmentRequest struct {
	FlatObservationEvent
	QueueOperation     AssignmentOperation `json:"queueOperation,omitempty"`
	QueueResourceID    string              `json:"queueResourceId,omitempty"`
	AssigneeOperation  AssignmentOperation `json:"assigneeOperation,omitempty"`
	AssigneeResourceID string              `json:"assigneeResourceId,omitempty"`
}

// FlatDecisionRequest records a decision identified by DecisionCode or DecisionTypeID.
// ChildID identifies an item within the case using the source system's ID.
type FlatDecisionRequest struct {
	FlatObservationEvent
	DecisionCode   string `json:"decisionCode,omitempty"`
	DecisionTypeID string `json:"decisionTypeId,omitempty"`
	DecisionName   string `json:"decisionName,omitempty"`
	SystemCode     string `json:"systemCode,omitempty"`
	SystemID       string `json:"systemId,omitempty"`
	SystemName     string `json:"systemName,omitempty"`
	ReasonCode     string `json:"reasonCode,omitempty"`
	ReasonID       string `json:"reasonId,omitempty"`
	ReasonName     string `json:"reasonName,omitempty"`
	ChildID        string `json:"childId,omitempty"`
}

// SubmitFlatMovement records a movement in the credential's workstream by default.
func (c *Client) SubmitFlatMovement(ctx context.Context, req FlatMovementRequest, workstreamID ...string) (*ObservationReceipt, error) {
	return observationRequest[ObservationReceipt](ctx, c, http.MethodPost, "movements", req, workstreamID...)
}

// SubmitFlatAssignment records independent queue and assignee changes.
func (c *Client) SubmitFlatAssignment(ctx context.Context, req FlatAssignmentRequest, workstreamID ...string) (*ObservationReceipt, error) {
	return observationRequest[ObservationReceipt](ctx, c, http.MethodPost, "assignments", req, workstreamID...)
}

// SubmitFlatDecision records a decision for a case or an item within it.
func (c *Client) SubmitFlatDecision(ctx context.Context, req FlatDecisionRequest, workstreamID ...string) (*ObservationReceipt, error) {
	return observationRequest[ObservationReceipt](ctx, c, http.MethodPost, "decisions", req, workstreamID...)
}
