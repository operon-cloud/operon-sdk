package operon_test

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	operon "github.com/operon-cloud/operon-sdk/go/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSubmitFlatObservationWireContract(t *testing.T) {
	const occurredAtJSON = "2026-12-04T09:05:09-08:00"
	occurredAt, err := time.Parse(time.RFC3339, occurredAtJSON)
	require.NoError(t, err)
	zero, maxDuration := int64(0), int64(math.MaxInt64)
	event := func(id string) operon.FlatObservationEvent {
		return operon.FlatObservationEvent{EventCorrelationID: id, CaseCorrelationID: "case-1", OccurredAt: occurredAt}
	}

	tests := map[string]struct {
		path, body string
		submit     func(context.Context, *operon.Client) (*operon.ObservationReceipt, error)
	}{
		"movement": {
			path: "/v1/workstreams/ws%2Fflat/movements",
			body: `{"eventCorrelationId":"movement","caseCorrelationId":"case-1","occurredAt":"2026-12-04T09:05:09-08:00",
				"actorResourceId":"actor-1","activeTimeSeconds":0,"stateCode":"IN_REVIEW","stateName":"In review",
				"systemCode":"did:example:um","systemId":"participant-1","systemName":"UM","reasonId":"reason-1","reasonName":"Ready"}`,
			submit: func(ctx context.Context, client *operon.Client) (*operon.ObservationReceipt, error) {
				movement := operon.FlatMovementRequest{
					FlatObservationEvent: event("movement"),
					StateCode:            "IN_REVIEW", StateName: "In review",
					SystemCode: "did:example:um", SystemID: "participant-1", SystemName: "UM",
					ReasonID: "reason-1", ReasonName: "Ready",
				}
				movement.ActorResourceID = "actor-1"
				movement.ActiveTimeSeconds = &zero
				return client.SubmitFlatMovement(ctx, movement)
			},
		},
		"assignment": {
			path: "/v1/workstreams/ws%2Fflat/assignments",
			body: `{"eventCorrelationId":"assignment","caseCorrelationId":"case-1","occurredAt":"2026-12-04T09:05:09-08:00",
				"queueOperation":"set","queueResourceId":"queue-1","assigneeOperation":"clear"}`,
			submit: func(ctx context.Context, client *operon.Client) (*operon.ObservationReceipt, error) {
				return client.SubmitFlatAssignment(ctx, operon.FlatAssignmentRequest{
					FlatObservationEvent: event("assignment"),
					QueueOperation:       operon.AssignmentSet, QueueResourceID: "queue-1", AssigneeOperation: operon.AssignmentClear,
				})
			},
		},
		"reassignment": {
			path: "/v1/workstreams/ws%2Fflat/assignments",
			body: `{"eventCorrelationId":"reassignment","caseCorrelationId":"case-1","occurredAt":"2026-12-04T09:05:09-08:00",
				"queueOperation":"clear","assigneeOperation":"set","assigneeResourceId":"reviewer-1"}`,
			submit: func(ctx context.Context, client *operon.Client) (*operon.ObservationReceipt, error) {
				return client.SubmitFlatAssignment(ctx, operon.FlatAssignmentRequest{
					FlatObservationEvent: event("reassignment"),
					QueueOperation:       operon.AssignmentClear, AssigneeOperation: operon.AssignmentSet, AssigneeResourceID: "reviewer-1",
				})
			},
		},
		"queue-only": {
			path: "/v1/workstreams/ws%2Fflat/assignments",
			body: `{"eventCorrelationId":"queue-only","caseCorrelationId":"case-1","occurredAt":"2026-12-04T09:05:09-08:00","queueOperation":"clear"}`,
			submit: func(ctx context.Context, client *operon.Client) (*operon.ObservationReceipt, error) {
				return client.SubmitFlatAssignment(ctx, operon.FlatAssignmentRequest{
					FlatObservationEvent: event("queue-only"),
					QueueOperation:       operon.AssignmentClear,
				})
			},
		},
		"decision": {
			path: "/v1/workstreams/explicit%20ws/decisions",
			body: `{"eventCorrelationId":"decision","caseCorrelationId":"case-1","occurredAt":"2026-12-04T09:05:09-08:00",
				"decisionTypeId":"decision-1","decisionName":"Approved","childId":"line-1",
				"systemCode":"did:example:um","reasonCode":"CRITERIA_MET","activeTimeSeconds":9223372036854775807}`,
			submit: func(ctx context.Context, client *operon.Client) (*operon.ObservationReceipt, error) {
				decision := operon.FlatDecisionRequest{
					FlatObservationEvent: event("decision"),
					DecisionTypeID:       "decision-1", DecisionName: "Approved",
					SystemCode: "did:example:um", ReasonCode: "CRITERIA_MET", ChildID: "line-1",
				}
				decision.ActiveTimeSeconds = &maxDuration
				return client.SubmitFlatDecision(ctx, decision, "explicit ws")
			},
		},
		"case-decision": {
			path: "/v1/workstreams/ws%2Fflat/decisions",
			body: `{"eventCorrelationId":"case-decision","caseCorrelationId":"case-1","occurredAt":"2026-12-04T09:05:09-08:00",
				"decisionCode":"CUSTOM_UNMAPPED"}`,
			submit: func(ctx context.Context, client *operon.Client) (*operon.ObservationReceipt, error) {
				return client.SubmitFlatDecision(ctx, operon.FlatDecisionRequest{
					FlatObservationEvent: event("case-decision"),
					DecisionCode:         "CUSTOM_UNMAPPED",
				})
			},
		},
	}
	token := newTokenWithClaims(map[string]any{
		"sub": "m2m:test-client", "customer_id": "customer", "workspace_id": "workspace",
		"workstream_id": "ws/flat", "source_did": "did:example:integrator", "api_capabilities": []string{"observations"},
	})
	var tokenExchanges atomic.Int32
	client, cleanup := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/token" {
			tokenExchanges.Add(1)
			assert.Equal(t, http.MethodPost, r.Method)
			assert.Equal(t, "client_credentials", r.FormValue("grant_type"))
			_ = json.NewEncoder(w).Encode(tokenResponse{AccessToken: token, TokenType: "Bearer", ExpiresIn: 300})
			return
		}
		assert.Equal(t, http.MethodPost, r.Method)
		assert.Equal(t, "Bearer "+token, r.Header.Get("Authorization"))
		assert.Equal(t, "application/json", r.Header.Get("Content-Type"))
		var actual map[string]any
		decoder := json.NewDecoder(r.Body)
		decoder.UseNumber()
		assert.NoError(t, decoder.Decode(&actual))
		id, _ := actual["eventCorrelationId"].(string)
		expected, ok := tests[id]
		if !assert.True(t, ok, "unexpected correlation ID %q", id) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		assert.Equal(t, expected.path, r.URL.RequestURI())
		var expectedBody map[string]any
		decoder = json.NewDecoder(strings.NewReader(expected.body))
		decoder.UseNumber()
		assert.NoError(t, decoder.Decode(&expectedBody))
		assert.Equal(t, expectedBody, actual)
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(operon.ObservationReceipt{
			ReceiptID: "receipt-" + id, SourceEventID: id, CaseCorrelationID: "case-1",
			Status: operon.ObservationAccepted, AcceptedAt: occurredAt.UTC(),
		})
	}, operon.Config{})
	defer cleanup()

	for id, tt := range tests {
		t.Run(id, func(t *testing.T) {
			receipt, err := tt.submit(t.Context(), client)
			require.NoError(t, err)
			require.Equal(t, "receipt-"+id, receipt.ReceiptID)
			require.Equal(t, id, receipt.SourceEventID)
			require.Equal(t, operon.ObservationAccepted, receipt.Status)
		})
	}
	require.Equal(t, int32(1), tokenExchanges.Load())
}

func TestSubmitFlatObservationPreservesSourceDIDError(t *testing.T) {
	const message = "This observation requires a credential with a source DID"
	provider := &rotatingTokenProvider{tokens: []operon.Token{{AccessToken: "bearer", WorkstreamID: "ws"}}}
	client, cleanup := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/v1/workstreams/ws/movements", r.URL.Path)
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"code": "SOURCE_DID_REQUIRED", "message": message, "request_id": "req-source-did",
		})
	}, operon.Config{TokenProvider: provider})
	defer cleanup()
	result, err := client.SubmitFlatMovement(t.Context(), operon.FlatMovementRequest{
		FlatObservationEvent: operon.FlatObservationEvent{
			EventCorrelationID: "event-1", CaseCorrelationID: "case-1",
			OccurredAt: time.Date(2026, 12, 4, 17, 5, 9, 0, time.UTC),
		},
		StateCode: "IN_REVIEW",
	})
	require.Nil(t, result)
	var apiErr *operon.APIError
	require.ErrorAs(t, err, &apiErr)
	require.Equal(t, http.StatusForbidden, apiErr.StatusCode)
	require.Equal(t, "SOURCE_DID_REQUIRED", apiErr.Code)
	require.Equal(t, message, apiErr.Message)
	require.Equal(t, "req-source-did", apiErr.RequestID)
}
