package operon_test

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	operon "github.com/operon-cloud/operon-sdk/go/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestObservationClientWithWorkstreamCredential(t *testing.T) {
	token := newTokenWithClaims(map[string]any{
		"sub": "m2m:test-client", "customer_id": "cust", "workspace_id": "space",
		"workstream_id": "ws/12", "api_capabilities": []string{"observations"},
	})
	const (
		base       = "/custom/client-api/v1/workstreams/"
		acceptedAt = "2026-12-01T19:10:00Z"
		config     = `{"workstreamId":"ws/12","operationMode":"observation",
			"capabilities":{"movements":true,"assignments":true,"decisions":true,"risks":false,"slaTracking":true},
			"states":[{"id":"state-review","sourceCode":"REVIEW","sourceName":"Review","displayName":"In review","sourceSystem":"UM","status":"active"}],
			"movementReasons":[],"decisionTypes":[],"decisionReasons":[],
			"systems":[{"id":"participant-1","sourceCode":"did:operon:test","sourceName":"UM","displayName":"UM","status":"active"}]}`
	)
	receipt := func(id, event, status, failureCode string) string {
		return fmt.Sprintf(`{"receiptId":%q,"sourceEventId":%q,"caseCorrelationId":"case-1","acceptedAt":%q,"status":%q,"failureCode":%q}`,
			id, event, acceptedAt, status, failureCode)
	}
	exchanges := []struct {
		method, path, body string
		status             int
		response           string
	}{
		{http.MethodGet, base + "ws%2F12/observation-configuration", "", http.StatusOK, config},
		{http.MethodPost, base + "ws%2F12/movements", `{
			"sourceEventId":"movement-1","caseCorrelationId":"case-1","occurredAt":"2026-12-01T14:09:00-05:00",
			"sourceSequence":9223372036854775807,"activeTimeSeconds":0,"actor":{"externalId":"staff","displayName":"Reviewer"},
			"state":{"sourceCode":"REVIEW"},"previousState":{"sourceName":"New"},"reason":{"sourceCode":"READY","sourceName":"Ready for review"}
		}`, http.StatusAccepted, receipt("r/1", "movement-1", "accepted", "")},
		{http.MethodPost, base + "ws%2F12/assignments", `{
			"sourceEventId":"assign-1","caseCorrelationId":"case-1","occurredAt":"2026-12-01T14:09:00-05:00",
			"operation":"set","assignee":{"externalId":"staff"}
		}`, http.StatusAccepted, receipt("r-2", "assign-1", "accepted", "")},
		{http.MethodPost, base + "ws%2F12/assignments", `{
			"sourceEventId":"assign-2","caseCorrelationId":"case-1","occurredAt":"2026-12-01T14:09:00-05:00","operation":"clear"
		}`, http.StatusAccepted, receipt("r-3", "assign-2", "accepted", "")},
		{http.MethodPost, base + "other%20ws/decisions", `{
			"sourceEventId":"decision-1","caseCorrelationId":"case-1","occurredAt":"2026-12-01T14:09:00-05:00",
			"decision":{"sourceName":"Approve"},"reason":{"sourceCode":"CRITERIA"},"state":{"sourceName":"Review"}
		}`, http.StatusAccepted, receipt("r-4", "decision-1", "accepted", "")},
		{http.MethodGet, base + "ws%2F12/observations/r%2F1", "", http.StatusOK, receipt("r/1", "movement-1", "published", "")},
		{http.MethodGet, base + "ws%2F12/observations/r-2", "", http.StatusOK, receipt("r-2", "assign-1", "failed", "PUBLISH_FAILED")},
	}
	var exchangeCount, tokenCount atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/oauth2/token" {
			tokenCount.Add(1)
			assert.Equal(t, http.MethodPost, r.Method)
			id, secret, ok := r.BasicAuth()
			assert.True(t, ok)
			assert.Equal(t, "test-client", id)
			assert.Equal(t, "test-secret", secret)
			assert.Equal(t, "client_credentials", r.FormValue("grant_type"))
			_ = json.NewEncoder(w).Encode(tokenResponse{AccessToken: token, TokenType: "Bearer", ExpiresIn: 300})
			return
		}
		i := int(exchangeCount.Add(1)) - 1
		if !assert.Less(t, i, len(exchanges)) {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		expected := exchanges[i]
		assert.Equal(t, expected.method, r.Method)
		assert.Equal(t, expected.path, r.URL.RequestURI())
		assert.Equal(t, "Bearer "+token, r.Header.Get("Authorization"))
		if expected.body != "" {
			assert.Equal(t, "application/json", r.Header.Get("Content-Type"))
			want := json.NewDecoder(strings.NewReader(expected.body))
			got := json.NewDecoder(r.Body)
			want.UseNumber()
			got.UseNumber()
			var expectedBody, actualBody map[string]any
			assert.NoError(t, want.Decode(&expectedBody))
			assert.NoError(t, got.Decode(&actualBody))
			assert.Equal(t, expectedBody, actualBody)
		} else {
			assert.Zero(t, r.ContentLength)
		}
		w.WriteHeader(expected.status)
		_, _ = w.Write([]byte(expected.response))
	}))
	defer server.Close()

	client, err := operon.NewClient(operon.Config{
		BaseURL: server.URL + "/custom/client-api/", TokenURL: server.URL + "/oauth2/token",
		ClientID: "test-client", ClientSecret: "test-secret",
	})
	require.NoError(t, err)
	defer client.Close()
	ctx := t.Context()

	cfg, err := client.GetObservationConfiguration(ctx)
	require.NoError(t, err)
	require.Equal(t, "ws/12", cfg.WorkstreamID)
	require.Equal(t, "observation", cfg.OperationMode)
	require.Equal(t, operon.ObservationCapabilities{Movements: true, Assignments: true, Decisions: true, SLATracking: true}, cfg.Capabilities)
	require.Equal(t, []operon.ObservationCatalogEntry{
		{ID: "state-review", SourceCode: "REVIEW", SourceName: "Review", DisplayName: "In review", SourceSystem: "UM", Status: "active"},
	}, cfg.States)
	require.Equal(t, []operon.ObservationCatalogEntry{}, cfg.MovementReasons)
	require.Equal(t, []operon.ObservationCatalogEntry{}, cfg.DecisionTypes)
	require.Equal(t, []operon.ObservationCatalogEntry{}, cfg.DecisionReasons)
	require.Equal(t, []operon.ObservationSystemCatalogEntry{
		{ObservationCatalogEntry: operon.ObservationCatalogEntry{
			ID: "participant-1", SourceCode: "did:operon:test", SourceName: "UM", DisplayName: "UM", Status: "active",
		}},
	}, cfg.Systems)

	occurredAt, err := time.Parse(time.RFC3339, "2026-12-01T14:09:00-05:00")
	require.NoError(t, err)
	event := operon.ObservationEvent{SourceEventID: "movement-1", CaseCorrelationID: "case-1", OccurredAt: occurredAt}
	zero, sequence := int64(0), int64(math.MaxInt64)
	movement := operon.MovementRequest{
		ObservationEvent: event,
		State:            operon.ObservationSourceValue{SourceCode: "REVIEW"},
		PreviousState:    &operon.ObservationSourceValue{SourceName: "New"},
		Reason:           &operon.ObservationSourceValue{SourceCode: "READY", SourceName: "Ready for review"},
	}
	movement.SourceSequence = &sequence
	movement.ActiveTimeSeconds = &zero
	movement.Actor = &operon.ObservationActor{ExternalID: "staff", DisplayName: "Reviewer"}
	submitted, err := client.SubmitMovement(ctx, movement)
	require.NoError(t, err)
	require.Equal(t, "r/1", submitted.ReceiptID)
	require.Equal(t, "movement-1", submitted.SourceEventID)
	require.Equal(t, "case-1", submitted.CaseCorrelationID)
	require.Equal(t, operon.ObservationAccepted, submitted.Status)
	require.Equal(t, acceptedAt, submitted.AcceptedAt.Format(time.RFC3339))

	event.SourceEventID = "assign-1"
	assigned, err := client.SubmitAssignment(ctx, operon.AssignmentRequest{
		ObservationEvent: event, Operation: operon.AssignmentSet, Assignee: &operon.ObservationActor{ExternalID: "staff"},
	})
	require.NoError(t, err)
	require.Equal(t, operon.ObservationAccepted, assigned.Status)
	event.SourceEventID = "assign-2"
	cleared, err := client.SubmitAssignment(ctx, operon.AssignmentRequest{ObservationEvent: event, Operation: operon.AssignmentClear})
	require.NoError(t, err)
	require.Equal(t, operon.ObservationAccepted, cleared.Status)
	event.SourceEventID = "decision-1"
	decided, err := client.SubmitDecision(ctx, operon.DecisionRequest{
		ObservationEvent: event,
		Decision:         operon.ObservationSourceValue{SourceName: "Approve"},
		Reason:           &operon.ObservationSourceValue{SourceCode: "CRITERIA"},
		State:            &operon.ObservationSourceValue{SourceName: "Review"},
	}, " other ws ")
	require.NoError(t, err)
	require.Equal(t, operon.ObservationAccepted, decided.Status)

	published, err := client.GetObservationReceipt(ctx, submitted.ReceiptID)
	require.NoError(t, err)
	require.Equal(t, operon.ObservationPublished, published.Status)
	failed, err := client.GetObservationReceipt(ctx, assigned.ReceiptID)
	require.NoError(t, err)
	require.Equal(t, operon.ObservationFailed, failed.Status)
	require.Equal(t, "PUBLISH_FAILED", failed.FailureCode)
	require.Equal(t, int32(len(exchanges)), exchangeCount.Load())
	require.Equal(t, int32(1), tokenCount.Load())
}

func TestObservationConfigurationStatesForSystem(t *testing.T) {
	provider := &rotatingTokenProvider{tokens: []operon.Token{{AccessToken: "bearer", WorkstreamID: "ws"}}}
	client, cleanup := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodGet, r.Method)
		assert.Equal(t, "/v1/workstreams/ws/observation-configuration", r.URL.Path)
		_, _ = w.Write([]byte(`{
			"states": [
				{"id":"state-new","sourceCode":"NEW","sourceName":"New","displayName":"New"},
				{"id":"state-review","sourceCode":"REVIEW","sourceName":"Review","displayName":"In review"},
				{"sourceName":"Unassigned","displayName":"Unassigned"}
			],
			"systems": [
				{"id":"system-a","sourceCode":"did:operon:test","sourceName":"UM","displayName":"UM",
				 "stateIds":["state-review","state-removed","REVIEW","STATE-NEW","","state-new"]},
				{"id":"system-omitted"},
				{"id":"system-empty","stateIds":[]},
				{"id":"system-stale","stateIds":["state-removed"]}
			]
		}`))
	}, operon.Config{TokenProvider: provider})
	defer cleanup()

	config, err := client.GetObservationConfiguration(t.Context())
	require.NoError(t, err)
	require.Len(t, config.States, 3)
	require.Len(t, config.Systems, 4)
	wantStates := []operon.ObservationCatalogEntry{config.States[1], config.States[0]}
	if got := config.StatesForSystem("system-a"); !slices.Equal(got, wantStates) {
		t.Errorf("resolved states = %v, want %v", got, wantStates)
	}
	require.Equal(t, []string{"state-review", "state-removed", "REVIEW", "STATE-NEW", "", "state-new"}, config.Systems[0].StateIDs)
	require.Nil(t, config.Systems[1].StateIDs)
	require.Equal(t, []string{}, config.Systems[2].StateIDs)
	for _, id := range []string{"system-omitted", "system-empty", "system-stale", "SYSTEM-A", " system-a ", "did:operon:test", "UM", ""} {
		require.Nil(t, config.StatesForSystem(id), "ID %q", id)
	}
	var missingConfig *operon.ObservationConfiguration
	require.Nil(t, missingConfig.StatesForSystem("system-a"))
}

func TestObservationClientPreservesAPIErrors(t *testing.T) {
	tests := []struct {
		status                 int
		code, message, request string
	}{
		{http.StatusForbidden, "API_CAPABILITY_REQUIRED", "Observations capability required", "req-capability"},
		{http.StatusConflict, "OBSERVATION_CONFLICT", "Observation conflicts with the existing event", "req-conflict"},
	}
	for _, tt := range tests {
		t.Run(tt.code, func(t *testing.T) {
			provider := &rotatingTokenProvider{tokens: []operon.Token{{AccessToken: "bearer", WorkstreamID: "ws"}}}
			client, cleanup := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				assert.Equal(t, "/v1/workstreams/ws/movements", r.URL.Path)
				w.WriteHeader(tt.status)
				_ = json.NewEncoder(w).Encode(map[string]string{"code": tt.code, "message": tt.message, "request_id": tt.request})
			}, operon.Config{TokenProvider: provider})
			defer cleanup()

			receipt, err := client.SubmitMovement(t.Context(), operon.MovementRequest{
				ObservationEvent: operon.ObservationEvent{
					SourceEventID: "event-1", CaseCorrelationID: "case-1", OccurredAt: time.Date(2026, 12, 1, 14, 9, 0, 0, time.UTC),
				},
				State: operon.ObservationSourceValue{SourceCode: "REVIEW"},
			})
			require.Nil(t, receipt)
			var apiErr *operon.APIError
			require.ErrorAs(t, err, &apiErr)
			require.Equal(t, tt.status, apiErr.StatusCode)
			require.Equal(t, tt.code, apiErr.Code)
			require.Equal(t, tt.message, apiErr.Message)
			require.Equal(t, tt.request, apiErr.RequestID)
		})
	}
}
