package operon

import (
	"context"
	"net/http"
	"net/url"
	"time"

	"github.com/operon-cloud/operon-sdk/go/v2/internal/apierrors"
	"github.com/operon-cloud/operon-sdk/go/v2/internal/httpx"
)

// WorkstreamClient reports and reads workflow activity in the Workstream scoped to the credential.
type WorkstreamClient struct {
	client             *Client
	workstreamOverride string
}

// Workstream returns a workflow client that shares this client's credentials and transport.
func (c *Client) Workstream() *WorkstreamClient {
	return &WorkstreamClient{client: c}
}

func (c *Client) workflowFor(workstreamID ...string) *WorkstreamClient {
	// A missing override defers resolution to the current token on each request.
	return &WorkstreamClient{client: c, workstreamOverride: firstNonEmpty(workstreamID...)}
}

// Movement reports that a case entered a state identified by StateCode or StateID.
type Movement struct {
	EventCorrelationID string    `json:"eventCorrelationId,omitempty"`
	CaseCorrelationID  string    `json:"caseCorrelationId"`
	OccurredAt         time.Time `json:"occurredAt"`
	ActorResourceID    string    `json:"actorResourceId,omitempty"`
	ActorExternalID    string    `json:"actorExternalId,omitempty"`   // ID from the credential's source system.
	ActorName          string    `json:"actorName,omitempty"`         // Optional. Requires ActorResourceID or ActorExternalID.
	ActiveTimeSeconds  *int64    `json:"activeTimeSeconds,omitempty"` // A pointer to zero records a measured zero.
	StateCode          string    `json:"stateCode,omitempty"`
	StateID            string    `json:"stateId,omitempty"`
	StateName          string    `json:"stateName,omitempty"`
	SystemCode         string    `json:"systemCode,omitempty"`
	SystemID           string    `json:"systemId,omitempty"`
	SystemName         string    `json:"systemName,omitempty"`
	ReasonCode         string    `json:"reasonCode,omitempty"`
	ReasonID           string    `json:"reasonId,omitempty"`
	ReasonName         string    `json:"reasonName,omitempty"`
}

// Assignment updates the case's queue, assignee, or both.
// For AssignmentSet, supply the matching Resource ID or External ID.
// For AssignmentClear, omit the IDs and name for that dimension.
// An empty operation leaves that dimension unchanged.
type Assignment struct {
	EventCorrelationID string              `json:"eventCorrelationId,omitempty"`
	CaseCorrelationID  string              `json:"caseCorrelationId"`
	OccurredAt         time.Time           `json:"occurredAt"`
	ActorResourceID    string              `json:"actorResourceId,omitempty"`
	ActorExternalID    string              `json:"actorExternalId,omitempty"`   // ID from the credential's source system.
	ActorName          string              `json:"actorName,omitempty"`         // Optional. Requires ActorResourceID or ActorExternalID.
	ActiveTimeSeconds  *int64              `json:"activeTimeSeconds,omitempty"` // A pointer to zero records a measured zero.
	QueueOperation     AssignmentOperation `json:"queueOperation,omitempty"`
	QueueResourceID    string              `json:"queueResourceId,omitempty"`
	QueueExternalID    string              `json:"queueExternalId,omitempty"` // ID from the credential's source system.
	QueueName          string              `json:"queueName,omitempty"`       // Optional. Requires QueueResourceID or QueueExternalID.
	AssigneeOperation  AssignmentOperation `json:"assigneeOperation,omitempty"`
	AssigneeResourceID string              `json:"assigneeResourceId,omitempty"`
	AssigneeExternalID string              `json:"assigneeExternalId,omitempty"` // ID from the credential's source system.
	AssigneeName       string              `json:"assigneeName,omitempty"`       // Optional. Requires AssigneeResourceID or AssigneeExternalID.
}

// Decision reports a decision identified by DecisionCode or DecisionTypeID.
// ChildID optionally identifies an item within the case using the source system's ID.
type Decision struct {
	EventCorrelationID string    `json:"eventCorrelationId,omitempty"`
	CaseCorrelationID  string    `json:"caseCorrelationId"`
	OccurredAt         time.Time `json:"occurredAt"`
	ActorResourceID    string    `json:"actorResourceId,omitempty"`
	ActorExternalID    string    `json:"actorExternalId,omitempty"`   // ID from the credential's source system.
	ActorName          string    `json:"actorName,omitempty"`         // Optional. Requires ActorResourceID or ActorExternalID.
	ActiveTimeSeconds  *int64    `json:"activeTimeSeconds,omitempty"` // A pointer to zero records a measured zero.
	DecisionCode       string    `json:"decisionCode,omitempty"`
	DecisionTypeID     string    `json:"decisionTypeId,omitempty"`
	DecisionName       string    `json:"decisionName,omitempty"`
	SystemCode         string    `json:"systemCode,omitempty"`
	SystemID           string    `json:"systemId,omitempty"`
	SystemName         string    `json:"systemName,omitempty"`
	ReasonCode         string    `json:"reasonCode,omitempty"`
	ReasonID           string    `json:"reasonId,omitempty"`
	ReasonName         string    `json:"reasonName,omitempty"`
	ChildID            string    `json:"childId,omitempty"`
}

// Receipt identifies a submitted workflow event and describes its processing status.
type Receipt = ObservationReceipt

// ReportMovement submits a movement and optional name:value case tags to the credential's Workstream.
func (c *WorkstreamClient) ReportMovement(ctx context.Context, movement Movement, tags ...string) (*Receipt, error) {
	body := struct {
		Movement
		Tags []string `json:"tags,omitempty"`
	}{Movement: movement, Tags: tags}
	return c.reportMovement(ctx, body)
}

func (c *WorkstreamClient) reportMovement(ctx context.Context, body any) (*Receipt, error) {
	return workstreamRequest[Receipt](ctx, c, http.MethodPost, "movements", body)
}

// ReportAssignment submits queue or assignee changes and optional name:value case tags.
func (c *WorkstreamClient) ReportAssignment(ctx context.Context, assignment Assignment, tags ...string) (*Receipt, error) {
	body := struct {
		Assignment
		Tags []string `json:"tags,omitempty"`
	}{Assignment: assignment, Tags: tags}
	return c.reportAssignment(ctx, body)
}

func (c *WorkstreamClient) reportAssignment(ctx context.Context, body any) (*Receipt, error) {
	return workstreamRequest[Receipt](ctx, c, http.MethodPost, "assignments", body)
}

// ReportDecision submits a decision and optional name:value case tags.
func (c *WorkstreamClient) ReportDecision(ctx context.Context, decision Decision, tags ...string) (*Receipt, error) {
	body := struct {
		Decision
		Tags []string `json:"tags,omitempty"`
	}{Decision: decision, Tags: tags}
	return c.reportDecision(ctx, body)
}

func (c *WorkstreamClient) reportDecision(ctx context.Context, body any) (*Receipt, error) {
	return workstreamRequest[Receipt](ctx, c, http.MethodPost, "decisions", body)
}

// GetReceipt retrieves a workflow receipt while its status record is available.
func (c *WorkstreamClient) GetReceipt(ctx context.Context, receiptID string) (*Receipt, error) {
	return workstreamRequest[Receipt](ctx, c, http.MethodGet, "receipts/"+url.PathEscape(receiptID), nil)
}

func workstreamRequest[T any](ctx context.Context, c *WorkstreamClient, method, resource string, body any) (*T, error) {
	if err := c.client.ensureInitialized(ctx); err != nil {
		return nil, err
	}
	token, err := c.client.token(ctx)
	if err != nil {
		return nil, err
	}
	workstreamID, err := resolveWorkstreamIDWithDefault(token.WorkstreamID, c.workstreamOverride)
	if err != nil {
		return nil, err
	}
	path := "/v2/workstreams/" + url.PathEscape(workstreamID) + "/" + resource
	resp, err := c.client.authorizedJSONRequest(ctx, method, path, token.AccessToken, body)
	if err != nil {
		return nil, err
	}
	defer closeSilently(resp)
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		apiErr, err := apierrors.Decode(resp)
		if err != nil {
			return nil, err
		}
		return nil, apiErr
	}
	var result T
	if err := httpx.DecodeJSON(resp, &result); err != nil {
		return nil, err
	}
	return &result, nil
}
