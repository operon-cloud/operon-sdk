package operon_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	operon "github.com/operon-cloud/operon-sdk/go/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestObservationReadContracts(t *testing.T) {
	const (
		prefix  = "/gateway/client-api/v1/workstreams/stream%2Fdemo/"
		caseID  = "case+field &value=9# café"
		query   = "?caseId=case%2Bfield+%26value%3D9%23+caf%C3%A9"
		current = `{"id":"case+field &value=9# café","correlationId":"source-case","state":"In review",
			"lastKnownStateId":"state-1","lastKnownStateCode":"REVIEW","lastKnownStateLabel":"In review",
			"systemId":"participant-1","systemCode":"did:example:um","systemName":"UM",
			"queueResourceId":"resource-queue","assigneeResourceId":null,"lastActivityAt":"2026-12-04T17:06:23Z"}`
		previous = `{"id":"case-older","queueResourceId":null,"assigneeResourceId":"resource-user",
			"lastActivityAt":"2026-12-03T17:05:09Z"}`
		unknown = `{"id":"case-imported","lastActivityAt":"2026-12-02T17:05:09Z"}`
		history = `{"case":{"caseId":"case+field &value=9# café","correlationId":"source-case","currentState":"In review",
			"currentStateSource":{"id":"state-1","sourceCode":"REVIEW","sourceName":"Review"},
			"currentStateSince":"2026-12-04T17:05:09Z","createdAt":"2026-12-03T17:05:09Z","lastTouchAt":"2026-12-04T17:06:23Z",
			"stateHistory":[
				{"eventId":"decision-older","type":"decision","timestamp":"2026-12-03T17:05:09Z","timelineKind":"touch",
				 "decisionMetadata":{"decisionCode":"LEGACY_CODE","eventCorrelationId":"source-decision-older"}},
				{"eventId":"movement-1","type":"movement","timestamp":"2026-12-04T17:05:09Z","timelineKind":"movement",
				 "state":"In review","stateKey":"state-1","previousState":"Submitted","fromStateId":"state-0","toStateId":"state-1",
				 "activeTimeSeconds":17},
				{"eventId":"assignment-1","type":"assignment","timestamp":"2026-12-04T17:05:32Z","timelineKind":"touch",
				 "assignmentOperation":"set","actorExternalId":"lead-1","assigneeExternalId":"reviewer-1",
				 "assigneeExternalDisplayName":"Reviewer","activeTimeSeconds":0,"durationMinutes":0.38333},
				{"eventId":"decision-1","type":"decision","timestamp":"2026-12-04T17:06:23Z","timelineKind":"touch",
				 "description":"Decision recorded","activeTimeSeconds":null,"decisionMetadata":{
				    "decisionTypeId":"type-1","decisionCode":"APPROVED","decisionName":"Approved",
				    "decisionReasonId":"reason-1","decisionReasonCode":"CRITERIA_MET","decisionReasonName":"Criteria met",
				    "stateCode":"REVIEW","childId":"service-line-1","eventCorrelationId":"source-decision-1"}}
			]},"futureField":true}`
	)
	token := newTokenWithClaims(map[string]any{
		"sub": "m2m:test-client", "workstream_id": "stream/demo", "api_capabilities": []string{"observations"},
	})
	responses := map[string]string{
		prefix + "observation-resources": `{"resources":[
			{"resourceId":"resource-queue","externalId":"queue-1","externalSource":"UM","displayName":"Review queue"},
			{"resourceId":"resource-user","externalId":"reviewer-1"}]}`,
		prefix + "observation-cases":                  `{"cases":[` + current + `,` + previous + `,` + unknown + `]}`,
		prefix + "observation-cases" + query:          `{"cases":[` + current + `]}`,
		prefix + "observation-cases?caseId=unmatched": `{"cases":[]}`,
		prefix + "observation-cases/history" + query:  history,
	}
	var tokenCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/oauth2/token" {
			tokenCalls.Add(1)
			assert.Equal(t, http.MethodPost, r.Method)
			assert.Equal(t, "client_credentials", r.FormValue("grant_type"))
			_ = json.NewEncoder(w).Encode(tokenResponse{AccessToken: token, TokenType: "Bearer", ExpiresIn: 300})
			return
		}
		assert.Equal(t, http.MethodGet, r.Method)
		assert.Equal(t, "Bearer "+token, r.Header.Get("Authorization"))
		assert.Zero(t, r.ContentLength)
		body, ok := responses[r.URL.RequestURI()]
		if !assert.True(t, ok, "unexpected request %s", r.URL.RequestURI()) {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = io.WriteString(w, body)
	}))
	defer server.Close()
	client, err := operon.NewClient(operon.Config{
		BaseURL: server.URL + "/gateway/client-api/", TokenURL: server.URL + "/oauth2/token",
		ClientID: "test-client", ClientSecret: "test-secret",
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, client.Close()) })
	ctx := t.Context()

	resources, err := client.ListObservationResources(ctx)
	require.NoError(t, err)
	require.Equal(t, []operon.ObservationResource{
		{ResourceID: "resource-queue", ExternalID: "queue-1", ExternalSource: "UM", DisplayName: "Review queue"},
		{ResourceID: "resource-user", ExternalID: "reviewer-1"},
	}, resources)

	cases, err := client.ListObservationCases(ctx)
	require.NoError(t, err)
	require.Len(t, cases, 3)
	require.Equal(t, caseID, cases[0].ID)
	require.Equal(t, "source-case", cases[0].CorrelationID)
	require.Equal(t, "In review", cases[0].State)
	require.Equal(t, "state-1", cases[0].LastKnownStateID)
	require.Equal(t, "REVIEW", cases[0].LastKnownStateCode)
	require.Equal(t, "In review", cases[0].LastKnownStateLabel)
	require.Equal(t, "participant-1", cases[0].SystemID)
	require.Equal(t, "did:example:um", cases[0].SystemCode)
	require.Equal(t, "UM", cases[0].SystemName)
	require.Equal(t, time.Date(2026, 12, 4, 17, 6, 23, 0, time.UTC), cases[0].LastActivityAt)
	require.Equal(t, "resource-queue", *cases[0].QueueResourceID.ID)
	require.Empty(t, *cases[0].AssigneeResourceID.ID)
	require.Empty(t, *cases[1].QueueResourceID.ID)
	require.Equal(t, "resource-user", *cases[1].AssigneeResourceID.ID)
	require.Nil(t, cases[2].QueueResourceID.ID)
	require.Nil(t, cases[2].AssigneeResourceID.ID)
	roundTrip, err := json.Marshal(cases)
	require.NoError(t, err)
	require.JSONEq(t, `[`+current+`,`+previous+`,`+unknown+`]`, string(roundTrip))

	found, err := client.GetObservationCase(ctx, caseID)
	require.NoError(t, err)
	require.Equal(t, &cases[0], found)
	missing, err := client.GetObservationCase(ctx, "unmatched")
	require.NoError(t, err)
	require.Nil(t, missing)

	detail, err := client.GetObservationCaseHistory(ctx, caseID)
	require.NoError(t, err)
	require.Equal(t, caseID, detail.CaseID)
	require.Equal(t, "source-case", detail.CorrelationID)
	require.Equal(t, "In review", detail.CurrentState)
	require.Equal(t, &operon.ObservationCaseStateSource{ID: "state-1", SourceCode: "REVIEW", SourceName: "Review"}, detail.CurrentStateSource)
	require.Len(t, detail.StateHistory, 4)
	historic, movement, assignment, decision := detail.StateHistory[0], detail.StateHistory[1], detail.StateHistory[2], detail.StateHistory[3]
	require.Equal(t, operon.ObservationHistoryDecision, historic.Type)
	require.NotNil(t, historic.DecisionMetadata)
	require.Equal(t, "LEGACY_CODE", historic.DecisionMetadata.DecisionCode)
	require.Empty(t, historic.DecisionMetadata.ChildID)
	require.Equal(t, "movement-1", movement.EventID)
	require.Equal(t, operon.ObservationHistoryMovement, movement.Type)
	require.Equal(t, "Submitted", movement.PreviousState)
	require.Equal(t, "state-1", movement.ToStateID)
	require.Equal(t, int64(17), *movement.ActiveTimeSeconds)
	require.Equal(t, time.Date(2026, 12, 4, 17, 5, 9, 0, time.UTC), movement.Timestamp)
	require.Equal(t, operon.ObservationHistoryAssignment, assignment.Type)
	require.Equal(t, operon.AssignmentSet, assignment.AssignmentOperation)
	require.Equal(t, "lead-1", assignment.ActorExternalID)
	require.Equal(t, "reviewer-1", assignment.AssigneeExternalID)
	require.Equal(t, int64(0), *assignment.ActiveTimeSeconds)
	require.Equal(t, 0.38333, *assignment.DurationMinutes)
	require.Equal(t, operon.ObservationHistoryDecision, decision.Type)
	require.Nil(t, decision.ActiveTimeSeconds)
	require.NotNil(t, decision.DecisionMetadata)
	require.Equal(t, "APPROVED", decision.DecisionMetadata.DecisionCode)
	require.Equal(t, "type-1", decision.DecisionMetadata.DecisionTypeID)
	require.Equal(t, "CRITERIA_MET", decision.DecisionMetadata.DecisionReasonCode)
	require.Equal(t, "service-line-1", decision.DecisionMetadata.ChildID)
	require.Equal(t, "source-decision-1", decision.DecisionMetadata.EventCorrelationID)
	require.True(t, historic.Timestamp.Before(movement.Timestamp))
	require.True(t, movement.Timestamp.Before(assignment.Timestamp))
	require.True(t, assignment.Timestamp.Before(decision.Timestamp))
	require.Equal(t, int32(1), tokenCalls.Load())
}

func TestObservationHistoryPreservesAPIErrors(t *testing.T) {
	tests := []struct {
		workstream, rawPath, caseID, code, message string
		status                                     int
	}{
		{"", "ws", "missing", "NOT_FOUND", "Case unavailable", http.StatusNotFound},
		{"", "ws", "large", "CASE_HISTORY_TOO_LARGE", "Case history exceeds the limit", http.StatusUnprocessableEntity},
		{"other workstream", "other%20workstream", "case-1", "FORBIDDEN", "Workstream does not match the credential", http.StatusForbidden},
	}
	for _, tc := range tests {
		t.Run(tc.code, func(t *testing.T) {
			provider := &rotatingTokenProvider{tokens: []operon.Token{{AccessToken: "bearer", WorkstreamID: "ws"}}}
			client, cleanup := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				assert.Equal(t, "/v1/workstreams/"+tc.rawPath+"/observation-cases/history?caseId="+tc.caseID, r.URL.RequestURI())
				assert.Equal(t, "Bearer bearer", r.Header.Get("Authorization"))
				w.WriteHeader(tc.status)
				_ = json.NewEncoder(w).Encode(map[string]string{"code": tc.code, "message": tc.message, "request_id": "req-history"})
			}, operon.Config{TokenProvider: provider})
			defer cleanup()

			detail, err := client.GetObservationCaseHistory(t.Context(), tc.caseID, tc.workstream)
			require.Nil(t, detail)
			var apiErr *operon.APIError
			require.ErrorAs(t, err, &apiErr)
			require.Equal(t, tc.status, apiErr.StatusCode)
			require.Equal(t, tc.code, apiErr.Code)
			require.Equal(t, tc.message, apiErr.Message)
			require.Equal(t, "req-history", apiErr.RequestID)
		})
	}
}
