package operon

import (
	"context"
	"net/http"
	"net/url"

	"github.com/operon-cloud/operon-sdk/go/v2/internal/apierrors"
	"github.com/operon-cloud/operon-sdk/go/v2/internal/httpx"
)

// SubmitMovement records a case movement in the credential's workstream by default.
func (c *Client) SubmitMovement(ctx context.Context, req MovementRequest, workstreamID ...string) (*ObservationReceipt, error) {
	return observationRequest[ObservationReceipt](ctx, c, http.MethodPost, "movements", req, workstreamID...)
}

// SubmitAssignment records an assignee set or clear event.
func (c *Client) SubmitAssignment(ctx context.Context, req AssignmentRequest, workstreamID ...string) (*ObservationReceipt, error) {
	return observationRequest[ObservationReceipt](ctx, c, http.MethodPost, "assignments", req, workstreamID...)
}

// SubmitDecision records a decision from the source system.
func (c *Client) SubmitDecision(ctx context.Context, req DecisionRequest, workstreamID ...string) (*ObservationReceipt, error) {
	return observationRequest[ObservationReceipt](ctx, c, http.MethodPost, "decisions", req, workstreamID...)
}

// GetObservationReceipt returns the current status of a submitted observation.
func (c *Client) GetObservationReceipt(ctx context.Context, receiptID string, workstreamID ...string) (*ObservationReceipt, error) {
	return observationRequest[ObservationReceipt](ctx, c, http.MethodGet, "observations/"+url.PathEscape(receiptID), nil, workstreamID...)
}

// GetObservationConfiguration returns the workstream's capture settings and source vocabulary.
func (c *Client) GetObservationConfiguration(ctx context.Context, workstreamID ...string) (*ObservationConfiguration, error) {
	return observationRequest[ObservationConfiguration](ctx, c, http.MethodGet, "observation-configuration", nil, workstreamID...)
}

func observationRequest[T any](ctx context.Context, c *Client, method, resource string, body any, workstreamID ...string) (*T, error) {
	if err := c.ensureInitialized(ctx); err != nil {
		return nil, err
	}
	token, err := c.token(ctx)
	if err != nil {
		return nil, err
	}
	target, err := resolveWorkstreamIDWithDefault(token.WorkstreamID, workstreamID...)
	if err != nil {
		return nil, err
	}
	path := "/v1/workstreams/" + url.PathEscape(target) + "/" + resource
	response, err := c.authorizedJSONRequest(ctx, method, path, token.AccessToken, body)
	if err != nil {
		return nil, err
	}
	defer closeSilently(response)
	if response.StatusCode >= http.StatusBadRequest {
		apiErr, err := apierrors.Decode(response)
		if err != nil {
			return nil, err
		}
		return nil, apiErr
	}
	var result T
	if err := httpx.DecodeJSON(response, &result); err != nil {
		return nil, err
	}
	return &result, nil
}
