package operon

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ObservationResource identifies a saved resource that can be used in an Observation request.
type ObservationResource struct {
	ResourceID     string `json:"resourceId"`
	ExternalID     string `json:"externalId"`
	ExternalSource string `json:"externalSource,omitempty"`
	DisplayName    string `json:"displayName,omitempty"`
}

// ObservationCaseSummary describes the case's latest observed state, system, and ownership.
type ObservationCaseSummary struct {
	ID                  string                    `json:"id"`
	CorrelationID       string                    `json:"correlationId,omitempty"`
	State               string                    `json:"state,omitempty"`
	LastKnownStateID    string                    `json:"lastKnownStateId,omitempty"`
	LastKnownStateCode  string                    `json:"lastKnownStateCode,omitempty"`
	LastKnownStateLabel string                    `json:"lastKnownStateLabel,omitempty"`
	SystemID            string                    `json:"systemId,omitempty"`
	SystemCode          string                    `json:"systemCode,omitempty"`
	SystemName          string                    `json:"systemName,omitempty"`
	QueueResourceID     ObservationCaseResourceID `json:"queueResourceId,omitzero"`
	AssigneeResourceID  ObservationCaseResourceID `json:"assigneeResourceId,omitzero"`
	LastActivityAt      time.Time                 `json:"lastActivityAt"`
}

// ObservationCaseResourceID distinguishes an unknown resource, an explicit clear, and a known ID.
// A nil ID means the field was omitted. A pointer to an empty string means the field was null.
type ObservationCaseResourceID struct {
	ID *string
}

func (r ObservationCaseResourceID) MarshalJSON() ([]byte, error) {
	if r.ID == nil || *r.ID == "" {
		return []byte("null"), nil
	}
	return json.Marshal(*r.ID)
}

func (r *ObservationCaseResourceID) UnmarshalJSON(data []byte) error {
	var id string
	if err := json.Unmarshal(data, &id); err != nil {
		return err
	}
	r.ID = &id
	return nil
}

// ObservationHistoryEventType identifies the family of a case history event.
type ObservationHistoryEventType string

const (
	ObservationHistoryMovement   ObservationHistoryEventType = "movement"
	ObservationHistoryAssignment ObservationHistoryEventType = "assignment"
	ObservationHistoryDecision   ObservationHistoryEventType = "decision"
)

// ObservationDecisionMetadata contains the source evidence stored for a decision.
type ObservationDecisionMetadata struct {
	Kind                       string `json:"kind"`
	DecisionTypeID             string `json:"decisionTypeId"`
	DecisionReasonID           string `json:"decisionReasonId"`
	DecisionCode               string `json:"decisionCode"`
	DecisionName               string `json:"decisionName"`
	DecisionReasonCode         string `json:"decisionReasonCode"`
	DecisionReasonName         string `json:"decisionReasonName"`
	PreviousDecisionCode       string `json:"previousDecisionCode"`
	PreviousDecisionName       string `json:"previousDecisionName"`
	PreviousDecisionReasonCode string `json:"previousDecisionReasonCode"`
	PreviousDecisionReasonName string `json:"previousDecisionReasonName"`
	StateID                    string `json:"stateId"`
	StateCode                  string `json:"stateCode"`
	StateName                  string `json:"stateName"`
	ChildID                    string `json:"childId"`
	SourceSystem               string `json:"sourceSystem"`
	EventCorrelationID         string `json:"eventCorrelationId"`
	SourceEventID              string `json:"sourceEventId"`
	SourceReference            string `json:"sourceReference"`
}

// ObservationHistoryEvent is the public presentation of an event in the case timeline.
type ObservationHistoryEvent struct {
	EventID                     string                       `json:"eventId"`
	Timestamp                   time.Time                    `json:"timestamp"`
	Type                        ObservationHistoryEventType  `json:"type"`
	TimelineKind                string                       `json:"timelineKind"`
	Description                 string                       `json:"description"`
	State                       string                       `json:"state"`
	StateKey                    string                       `json:"stateKey,omitempty"`
	PreviousState               string                       `json:"previousState,omitempty"`
	FromStateID                 string                       `json:"fromStateId,omitempty"`
	ToStateID                   string                       `json:"toStateId,omitempty"`
	MovementDirection           string                       `json:"movementDirection,omitempty"`
	AssignmentOperation         AssignmentOperation          `json:"assignmentOperation,omitempty"`
	Actor                       string                       `json:"actor"`
	ActorType                   string                       `json:"actorType"`
	ActorCategory               string                       `json:"actorCategory,omitempty"`
	ActorExternalID             string                       `json:"actorExternalId,omitempty"`
	ActorExternalDisplayName    string                       `json:"actorExternalDisplayName,omitempty"`
	ActorExternalSource         string                       `json:"actorExternalSource,omitempty"`
	AssigneeExternalID          string                       `json:"assigneeExternalId,omitempty"`
	AssigneeExternalDisplayName string                       `json:"assigneeExternalDisplayName,omitempty"`
	AssigneeExternalSource      string                       `json:"assigneeExternalSource,omitempty"`
	DecisionType                string                       `json:"decisionType,omitempty"`
	DecisionMetadata            *ObservationDecisionMetadata `json:"decisionMetadata,omitempty"`
	// ActiveTimeSeconds is measured work. Nil means the event has no measured duration.
	ActiveTimeSeconds *int64 `json:"activeTimeSeconds"`
	ActiveTimeSource  string `json:"activeTimeSource,omitempty"`
	// DurationMinutes is the elapsed time since the preceding timeline event, when available.
	DurationMinutes *float64 `json:"durationMinutes,omitempty"`
}

// ObservationCaseStateSource identifies the configured state and its original source vocabulary.
type ObservationCaseStateSource struct {
	ID         string `json:"id,omitempty"`
	SourceCode string `json:"sourceCode,omitempty"`
	SourceName string `json:"sourceName,omitempty"`
}

// ObservationCaseDetail describes a case and its chronologically ordered public event history.
type ObservationCaseDetail struct {
	CaseID             string                      `json:"caseId"`
	CorrelationID      string                      `json:"correlationId,omitempty"`
	ExternalRef        string                      `json:"externalRef,omitempty"`
	CurrentState       string                      `json:"currentState"`
	CurrentStateSource *ObservationCaseStateSource `json:"currentStateSource,omitempty"`
	CurrentStateSince  *time.Time                  `json:"currentStateSince,omitempty"`
	CreatedAt          time.Time                   `json:"createdAt"`
	LastTouchAt        time.Time                   `json:"lastTouchAt"`
	StateHistory       []ObservationHistoryEvent   `json:"stateHistory"`
}

type observationResourcesResponse struct {
	Resources []ObservationResource `json:"resources"`
}

type observationCasesResponse struct {
	Cases []ObservationCaseSummary `json:"cases"`
}

type observationCaseHistoryResponse struct {
	Case ObservationCaseDetail `json:"case"`
}

// ListResources returns the saved resources in this Workstream.
func (c *WorkstreamClient) ListResources(ctx context.Context) ([]ObservationResource, error) {
	response, err := workstreamRequest[observationResourcesResponse](ctx, c, http.MethodGet, "resources", nil)
	if err != nil {
		return nil, err
	}
	return response.Resources, nil
}

// ListCases returns up to ten Cases ordered by most recent activity.
func (c *WorkstreamClient) ListCases(ctx context.Context) ([]ObservationCaseSummary, error) {
	response, err := workstreamRequest[observationCasesResponse](ctx, c, http.MethodGet, "cases", nil)
	if err != nil {
		return nil, err
	}
	return response.Cases, nil
}

// GetCase returns a Case by its platform ID. A missing Case returns a 404 APIError.
func (c *WorkstreamClient) GetCase(ctx context.Context, caseID string) (*ObservationCaseSummary, error) {
	path, err := casePath(caseID)
	if err != nil {
		return nil, err
	}
	return workstreamRequest[ObservationCaseSummary](ctx, c, http.MethodGet, path, nil)
}

// LookupCaseByCorrelationID returns a Case by its exact source correlation ID.
// A missing Case returns a 404 APIError.
func (c *WorkstreamClient) LookupCaseByCorrelationID(ctx context.Context, correlationID string) (*ObservationCaseSummary, error) {
	body := struct {
		CorrelationID string `json:"correlationId"`
	}{CorrelationID: correlationID}
	return workstreamRequest[ObservationCaseSummary](ctx, c, http.MethodPost, "cases/lookup", body)
}

// GetCaseHistory returns the Case detail and complete event history by platform Case ID.
func (c *WorkstreamClient) GetCaseHistory(ctx context.Context, caseID string) (*ObservationCaseDetail, error) {
	path, err := casePath(caseID)
	if err != nil {
		return nil, err
	}
	response, err := workstreamRequest[observationCaseHistoryResponse](ctx, c, http.MethodGet, path+"/history", nil)
	if err != nil {
		return nil, err
	}
	return &response.Case, nil
}

func casePath(caseID string) (string, error) {
	// Empty and dot segments can resolve to a different endpoint.
	if strings.TrimSpace(caseID) == "" || caseID == "." || caseID == ".." {
		return "", errors.New("invalid platform Case ID")
	}
	return "cases/" + url.PathEscape(caseID), nil
}

// ListObservationResources returns saved resources in the Observation workstream.
func (c *Client) ListObservationResources(ctx context.Context, workstreamID ...string) ([]ObservationResource, error) {
	return c.workflowFor(workstreamID...).ListResources(ctx)
}

// ListObservationCases returns up to ten cases by most recent activity in the Observation workstream.
func (c *Client) ListObservationCases(ctx context.Context, workstreamID ...string) ([]ObservationCaseSummary, error) {
	return c.workflowFor(workstreamID...).ListCases(ctx)
}

// GetObservationCase looks up an exact platform case ID and returns (nil, nil) if the Case is absent.
func (c *Client) GetObservationCase(ctx context.Context, caseID string, workstreamID ...string) (*ObservationCaseSummary, error) {
	summary, err := c.workflowFor(workstreamID...).GetCase(ctx, caseID)
	var apiErr *APIError
	// The gateway also uses NOT_FOUND when it cannot resolve the Workstream.
	if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound && apiErr.Code == "NOT_FOUND" && apiErr.Message == "Case not found" {
		return nil, nil
	}
	return summary, err
}

// GetObservationCaseHistory returns the public case detail and its event history in chronological order.
func (c *Client) GetObservationCaseHistory(ctx context.Context, caseID string, workstreamID ...string) (*ObservationCaseDetail, error) {
	return c.workflowFor(workstreamID...).GetCaseHistory(ctx, caseID)
}
