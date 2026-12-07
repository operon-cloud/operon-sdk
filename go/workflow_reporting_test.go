package operon_test

import (
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	operon "github.com/operon-cloud/operon-sdk/go/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type workflowExchange struct {
	method, uri, token, body string
	status                   int
	response                 string
}

func newWorkflowTestClient(t *testing.T, tokens []operon.Token, exchanges []workflowExchange) (*operon.Client, *atomic.Int32) {
	t.Helper()
	var requests atomic.Int32
	client, cleanup := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		index := int(requests.Add(1) - 1)
		if !assert.Less(t, index, len(exchanges), "unexpected %s %s", r.Method, r.URL.RequestURI()) {
			w.WriteHeader(http.StatusNotFound)
			return
		}

		expected := exchanges[index]
		assert.Equal(t, expected.method, r.Method)
		assert.Equal(t, expected.uri, r.URL.RequestURI())
		assert.Equal(t, "Bearer "+expected.token, r.Header.Get("Authorization"))
		body, err := io.ReadAll(r.Body)
		assert.NoError(t, err)
		if expected.body == "" {
			assert.Empty(t, body)
		} else {
			assert.Equal(t, "application/json", r.Header.Get("Content-Type"))
			assert.JSONEq(t, expected.body, string(body))
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(expected.status)
		_, _ = io.WriteString(w, expected.response)
	}, operon.Config{TokenProvider: &rotatingTokenProvider{tokens: tokens}})
	t.Cleanup(func() {
		cleanup()
		assert.Equal(t, int32(len(exchanges)), requests.Load())
	})
	return client, &requests
}

func TestWorkflowReportingUsesV2AndCurrentWorkstream(t *testing.T) {
	const prefix = "/v2/workstreams/"
	const acceptedAt = "2026-12-07T15:30:00Z"
	client, _ := newWorkflowTestClient(t, []operon.Token{
		{AccessToken: "initial-token", WorkstreamID: "initial-workstream"},
		{AccessToken: "configuration-token", WorkstreamID: "ws/clinical"},
		{AccessToken: "reporting-token", WorkstreamID: "ws/updated"},
	}, []workflowExchange{
		{
			method: http.MethodGet, uri: prefix + "ws%2Fclinical/configuration", token: "configuration-token",
			status: http.StatusOK,
			response: `{
				"workstreamId":"ws/clinical","name":"Clinical Review",
				"capabilities":{"movements":true,"assignments":true,"decisions":true},
				"states":[{"id":"state-new","sourceCode":"NEW"},{"id":"state-review","sourceCode":"REVIEW"}],
				"systems":[{"id":"system-1","sourceCode":"did:example:intake","stateIds":["state-review","unknown","state-new"]}],
				"movementReasons":[{"id":"reason-1","sourceCode":"HANDOFF"}],
				"decisionTypes":[{"id":"type-1","sourceCode":"APPROVE"}],
				"decisionReasons":[{"id":"reason-2","sourceCode":"ELIGIBLE"}],
				"resources":[{"resourceId":"actor-1","externalId":"agent","displayName":"Reviewer"}]
			}`,
		},
		{
			method: http.MethodPost, uri: prefix + "ws%2Fupdated/movements", token: "reporting-token",
			body: `{
				"eventCorrelationId":"movement-1","caseCorrelationId":"case-1","occurredAt":"2026-12-07T10:29:00-05:00",
				"actorResourceId":"actor-1","activeTimeSeconds":0,"stateCode":"REVIEW","systemId":"system-1","reasonId":"reason-1"
			}`,
			status:   http.StatusCreated,
			response: `{"receiptId":"receipt-1","sourceEventId":"movement-1","caseCorrelationId":"case-1","status":"accepted","acceptedAt":"` + acceptedAt + `"}`,
		},
		{
			method: http.MethodPost, uri: prefix + "ws%2Fupdated/assignments", token: "reporting-token",
			body: `{
				"eventCorrelationId":"assignment-1","caseCorrelationId":"case-1","occurredAt":"2026-12-07T10:29:00-05:00",
				"queueOperation":"clear","assigneeOperation":"set","assigneeResourceId":"actor-1"
			}`,
			status:   http.StatusCreated,
			response: `{"receiptId":"receipt-2","status":"accepted"}`,
		},
		{
			method: http.MethodPost, uri: prefix + "ws%2Fupdated/decisions", token: "reporting-token",
			body: `{
				"eventCorrelationId":"decision-1","caseCorrelationId":"case-1","occurredAt":"2026-12-07T10:29:00-05:00",
				"decisionTypeId":"type-1","reasonCode":"ELIGIBLE","childId":"line-1"
			}`,
			status:   http.StatusCreated,
			response: `{"receiptId":"receipt-3","status":"accepted"}`,
		},
		{
			method: http.MethodGet, uri: prefix + "ws%2Fupdated/receipts/receipt-1", token: "reporting-token",
			status:   http.StatusOK,
			response: `{"receiptId":"receipt-1","sourceEventId":"movement-1","caseCorrelationId":"case-1","status":"accepted","acceptedAt":"` + acceptedAt + `"}`,
		},
		{
			method: http.MethodGet, uri: prefix + "ws%2Fupdated/receipts/receipt-1", token: "reporting-token",
			status:   http.StatusNotFound,
			response: `{"code":"NOT_FOUND","message":"Requested resource was not found"}`,
		},
		{
			method: http.MethodGet, uri: prefix + "ws%2Fupdated/receipts/receipt-3", token: "reporting-token",
			status:   http.StatusOK,
			response: `{"receiptId":"receipt-3","status":"failed","failureCode":"PUBLISH_FAILED"}`,
		},
		{
			method: http.MethodGet, uri: prefix + "ws%2Fupdated/receipts/retained", token: "reporting-token",
			status:   http.StatusOK,
			response: `{"receiptId":"retained","caseCorrelationId":"request-17","caseId":"case-42","status":"published"}`,
		},
	})

	ctx := t.Context()
	workflow := client.Workstream()
	config, err := workflow.GetConfiguration(ctx)
	require.NoError(t, err)
	require.Equal(t, "ws/clinical", config.WorkstreamID)
	require.Equal(t, "Clinical Review", config.Name)
	require.Equal(t, operon.ObservationCapabilities{Movements: true, Assignments: true, Decisions: true}, config.Capabilities)
	require.Len(t, config.States, 2)
	require.Len(t, config.Systems, 1)
	require.Len(t, config.MovementReasons, 1)
	require.Len(t, config.DecisionTypes, 1)
	require.Len(t, config.DecisionReasons, 1)
	require.Len(t, config.Resources, 1)
	require.Equal(t, []operon.ObservationCatalogEntry{config.States[1], config.States[0]}, config.StatesForSystem("system-1"))
	require.Equal(t, []string{"state-review", "unknown", "state-new"}, config.Systems[0].StateIDs)
	require.Equal(t, "HANDOFF", config.MovementReasons[0].SourceCode)
	require.Equal(t, "APPROVE", config.DecisionTypes[0].SourceCode)
	require.Equal(t, "ELIGIBLE", config.DecisionReasons[0].SourceCode)
	require.Equal(t, "actor-1", config.Resources[0].ResourceID)

	occurredAt, err := time.Parse(time.RFC3339, "2026-12-07T10:29:00-05:00")
	require.NoError(t, err)
	zero := int64(0)
	movement, err := workflow.ReportMovement(ctx, operon.Movement{
		EventCorrelationID: "movement-1", CaseCorrelationID: "case-1", OccurredAt: occurredAt,
		ActorResourceID: "actor-1", ActiveTimeSeconds: &zero, StateCode: "REVIEW", SystemID: "system-1", ReasonID: "reason-1",
	})
	require.NoError(t, err)
	require.Equal(t, "receipt-1", movement.ReceiptID)
	require.Equal(t, "movement-1", movement.SourceEventID)
	require.Equal(t, "case-1", movement.CaseCorrelationID)
	require.Empty(t, movement.CaseID)
	require.Equal(t, operon.ObservationAccepted, movement.Status)
	require.Equal(t, acceptedAt, movement.AcceptedAt.Format(time.RFC3339))

	assignment, err := workflow.ReportAssignment(ctx, operon.Assignment{
		EventCorrelationID: "assignment-1", CaseCorrelationID: "case-1", OccurredAt: occurredAt,
		QueueOperation: operon.AssignmentClear, AssigneeOperation: operon.AssignmentSet, AssigneeResourceID: "actor-1",
	})
	require.NoError(t, err)
	require.Equal(t, "receipt-2", assignment.ReceiptID)
	require.Equal(t, operon.ObservationAccepted, assignment.Status)

	decision, err := workflow.ReportDecision(ctx, operon.Decision{
		EventCorrelationID: "decision-1", CaseCorrelationID: "case-1", OccurredAt: occurredAt,
		DecisionTypeID: "type-1", ReasonCode: "ELIGIBLE", ChildID: "line-1",
	})
	require.NoError(t, err)
	require.Equal(t, "receipt-3", decision.ReceiptID)
	require.Equal(t, operon.ObservationAccepted, decision.Status)

	pending, err := workflow.GetReceipt(ctx, movement.ReceiptID)
	require.NoError(t, err)
	require.Equal(t, operon.ObservationAccepted, pending.Status)
	unavailable, err := workflow.GetReceipt(ctx, movement.ReceiptID)
	require.Nil(t, unavailable)
	var apiErr *operon.APIError
	require.ErrorAs(t, err, &apiErr)
	require.Equal(t, http.StatusNotFound, apiErr.StatusCode)
	require.Equal(t, "NOT_FOUND", apiErr.Code)
	failed, err := workflow.GetReceipt(ctx, decision.ReceiptID)
	require.NoError(t, err)
	require.Equal(t, operon.ObservationFailed, failed.Status)
	require.Equal(t, "PUBLISH_FAILED", failed.FailureCode)
	published, err := workflow.GetReceipt(ctx, "retained")
	require.NoError(t, err)
	require.Equal(t, "case-42", published.CaseID)
	require.Equal(t, "request-17", published.CaseCorrelationID)
}

func TestWorkflowCreateCaseSendsOneOpeningMovement(t *testing.T) {
	const openingFields = `"eventCorrelationId":"open-1","caseCorrelationId":"case-1","occurredAt":"2026-12-07T15:00:00Z",
		"activeTimeSeconds":0,"stateId":"state-new","systemCode":"did:example:intake","reasonCode":"INTAKE"`
	const namedActorAndTags = `,"actorName":"Opening Actor","tags":["priority:urgent","review:manual"]`
	for _, test := range []struct {
		name            string
		actorResourceID string
		actorExternalID string
		actorName       string
		tags            []string
		body            string
	}{
		{
			name: "actor resource ID and tags", actorResourceID: "actor-1", actorName: "Opening Actor",
			tags: []string{"priority:urgent", "review:manual"},
			body: `{` + openingFields + `,"actorResourceId":"actor-1"` + namedActorAndTags + `}`,
		},
		{
			name: "actor external ID and tags", actorExternalID: "source-actor", actorName: "Opening Actor",
			tags: []string{"priority:urgent", "review:manual"},
			body: `{` + openingFields + `,"actorExternalId":"source-actor"` + namedActorAndTags + `}`,
		},
		{
			name: "nil tags", actorResourceID: "actor-1",
			body: `{` + openingFields + `,"actorResourceId":"actor-1"}`,
		},
		{
			name: "empty tags", actorResourceID: "actor-1", tags: []string{},
			body: `{` + openingFields + `,"actorResourceId":"actor-1"}`,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			client, _ := newWorkflowTestClient(t, []operon.Token{{AccessToken: "token", WorkstreamID: "ws"}}, []workflowExchange{
				{
					method: http.MethodPost, uri: "/v2/workstreams/ws/movements", token: "token", body: test.body,
					status: http.StatusCreated, response: `{"receiptId":"opened","status":"accepted"}`,
				},
			})
			zero := int64(0)
			receipt, err := client.Workstream().CreateCase(t.Context(), operon.Movement{
				EventCorrelationID: "open-1", CaseCorrelationID: "case-1", OccurredAt: time.Date(2026, 12, 7, 15, 0, 0, 0, time.UTC),
				ActorResourceID: test.actorResourceID, ActorExternalID: test.actorExternalID, ActorName: test.actorName, ActiveTimeSeconds: &zero,
				StateID: "state-new", SystemCode: "did:example:intake", ReasonCode: "INTAKE",
			}, test.tags)
			require.NoError(t, err)
			require.Equal(t, "opened", receipt.ReceiptID)
			require.Equal(t, operon.ObservationAccepted, receipt.Status)
		})
	}
}

func TestWorkflowWritesWithoutEventCorrelationID(t *testing.T) {
	const fields = `"caseCorrelationId":"case-1","occurredAt":"2026-12-07T15:00:00Z"`
	const prefix = "/v2/workstreams/ws/"
	client, _ := newWorkflowTestClient(t, []operon.Token{{AccessToken: "token", WorkstreamID: "ws"}}, []workflowExchange{
		{
			method: http.MethodPost, uri: prefix + "movements", token: "token", body: `{` + fields + `,"stateCode":"NEW"}`,
			status: http.StatusCreated, response: `{"receiptId":"r1","sourceEventId":"generated-opening","status":"accepted"}`,
		},
		{
			method: http.MethodPost, uri: prefix + "movements", token: "token", body: `{` + fields + `,"stateCode":"REVIEW"}`,
			status: http.StatusCreated, response: `{"receiptId":"r2","sourceEventId":"generated-movement","status":"accepted"}`,
		},
		{
			method: http.MethodPost, uri: prefix + "assignments", token: "token", body: `{` + fields + `,"queueOperation":"clear"}`,
			status: http.StatusCreated, response: `{"receiptId":"r3","sourceEventId":"generated-assignment","status":"accepted"}`,
		},
		{
			method: http.MethodPost, uri: prefix + "decisions", token: "token", body: `{` + fields + `,"decisionCode":"APPROVE"}`,
			status: http.StatusCreated, response: `{"receiptId":"r4","sourceEventId":"generated-decision","status":"accepted"}`,
		},
	})
	ctx := t.Context()
	ws := client.Workstream()
	occurredAt := time.Date(2026, 12, 7, 15, 0, 0, 0, time.UTC)
	opening, err := ws.CreateCase(ctx, operon.Movement{CaseCorrelationID: "case-1", OccurredAt: occurredAt, StateCode: "NEW"}, nil)
	require.NoError(t, err)
	require.Equal(t, "generated-opening", opening.SourceEventID)

	movement, err := ws.ReportMovement(ctx, operon.Movement{CaseCorrelationID: "case-1", OccurredAt: occurredAt, StateCode: "REVIEW"})
	require.NoError(t, err)
	require.Equal(t, "generated-movement", movement.SourceEventID)

	assignment, err := ws.ReportAssignment(ctx, operon.Assignment{CaseCorrelationID: "case-1", OccurredAt: occurredAt, QueueOperation: operon.AssignmentClear})
	require.NoError(t, err)
	require.Equal(t, "generated-assignment", assignment.SourceEventID)

	decision, err := ws.ReportDecision(ctx, operon.Decision{CaseCorrelationID: "case-1", OccurredAt: occurredAt, DecisionCode: "APPROVE"})
	require.NoError(t, err)
	require.Equal(t, "generated-decision", decision.SourceEventID)
}

func TestWorkflowReportsResourceNames(t *testing.T) {
	const prefix = "/v2/workstreams/ws/"
	const response = `{"receiptId":"receipt","status":"accepted"}`
	client, _ := newWorkflowTestClient(t, []operon.Token{{AccessToken: "token", WorkstreamID: "ws"}}, []workflowExchange{
		{
			method: http.MethodPost, uri: prefix + "movements", token: "token",
			body: `{
				"eventCorrelationId":"movement-1","caseCorrelationId":"case-1","occurredAt":"2026-12-07T15:00:00Z",
				"actorResourceId":"actor-1","actorName":"Intake Agent","stateCode":"NEW"
			}`,
			status: http.StatusCreated, response: response,
		},
		{
			method: http.MethodPost, uri: prefix + "assignments", token: "token",
			body: `{
				"eventCorrelationId":"assignment-1","caseCorrelationId":"case-1","occurredAt":"2026-12-07T15:00:00Z",
				"actorResourceId":"actor-1","actorName":"Intake Agent",
				"queueOperation":"set","queueResourceId":"queue-1","queueName":"Clinical Review",
				"assigneeOperation":"set","assigneeResourceId":"reviewer-1","assigneeName":"Clinical Reviewer"
			}`,
			status: http.StatusCreated, response: response,
		},
		{
			method: http.MethodPost, uri: prefix + "decisions", token: "token",
			body: `{
				"eventCorrelationId":"decision-1","caseCorrelationId":"case-1","occurredAt":"2026-12-07T15:00:00Z",
				"actorResourceId":"reviewer-1","actorName":"Clinical Reviewer","decisionCode":"APPROVE"
			}`,
			status: http.StatusCreated, response: response,
		},
	})
	ctx := t.Context()
	workflow := client.Workstream()
	occurredAt := time.Date(2026, 12, 7, 15, 0, 0, 0, time.UTC)
	emptyTags := []string{}
	_, err := workflow.ReportMovement(ctx, operon.Movement{
		EventCorrelationID: "movement-1", CaseCorrelationID: "case-1", OccurredAt: occurredAt,
		ActorResourceID: "actor-1", ActorName: "Intake Agent", StateCode: "NEW",
	}, emptyTags...)
	require.NoError(t, err)
	_, err = workflow.ReportAssignment(ctx, operon.Assignment{
		EventCorrelationID: "assignment-1", CaseCorrelationID: "case-1", OccurredAt: occurredAt,
		ActorResourceID: "actor-1", ActorName: "Intake Agent",
		QueueOperation: operon.AssignmentSet, QueueResourceID: "queue-1", QueueName: "Clinical Review",
		AssigneeOperation: operon.AssignmentSet, AssigneeResourceID: "reviewer-1", AssigneeName: "Clinical Reviewer",
	}, emptyTags...)
	require.NoError(t, err)
	_, err = workflow.ReportDecision(ctx, operon.Decision{
		EventCorrelationID: "decision-1", CaseCorrelationID: "case-1", OccurredAt: occurredAt,
		ActorResourceID: "reviewer-1", ActorName: "Clinical Reviewer", DecisionCode: "APPROVE",
	}, emptyTags...)
	require.NoError(t, err)
}

func TestWorkflowReportsExternalResourceIDsAndTags(t *testing.T) {
	const prefix = "/v2/workstreams/ws/"
	const response = `{"receiptId":"receipt","status":"accepted"}`
	const tagField = `,"tags":["  Priority:expedited  ","priority:expedited","priority:expedited","priority:manual review"]`
	client, _ := newWorkflowTestClient(t, []operon.Token{{AccessToken: "token", WorkstreamID: "ws"}}, []workflowExchange{
		{
			method: http.MethodPost, uri: prefix + "movements", token: "token",
			body: `{
				"eventCorrelationId":"movement-1","caseCorrelationId":"case-1","occurredAt":"2026-12-07T15:00:00Z",
				"actorExternalId":"intake-agent","actorName":"Intake Agent","stateCode":"NEW"` + tagField + `}`,
			status: http.StatusCreated, response: response,
		},
		{
			method: http.MethodPost, uri: prefix + "assignments", token: "token",
			body: `{
				"eventCorrelationId":"assignment-1","caseCorrelationId":"case-1","occurredAt":"2026-12-07T15:00:00Z",
				"actorExternalId":"intake-agent","actorName":"Intake Agent",
				"queueOperation":"set","queueExternalId":"review-queue","queueName":"Clinical Review",
				"assigneeOperation":"set","assigneeExternalId":"reviewer","assigneeName":"Clinical Reviewer"` + tagField + `}`,
			status: http.StatusCreated, response: response,
		},
		{
			method: http.MethodPost, uri: prefix + "decisions", token: "token",
			body: `{
				"eventCorrelationId":"decision-1","caseCorrelationId":"case-1","occurredAt":"2026-12-07T15:00:00Z",
				"actorExternalId":"reviewer","actorName":"Clinical Reviewer","decisionCode":"APPROVE"` + tagField + `}`,
			status: http.StatusCreated, response: response,
		},
	})
	ctx := t.Context()
	workflow := client.Workstream()
	occurredAt := time.Date(2026, 12, 7, 15, 0, 0, 0, time.UTC)
	tags := []string{"  Priority:expedited  ", "priority:expedited", "priority:expedited", "priority:manual review"}
	_, err := workflow.ReportMovement(ctx, operon.Movement{
		EventCorrelationID: "movement-1", CaseCorrelationID: "case-1", OccurredAt: occurredAt,
		ActorExternalID: "intake-agent", ActorName: "Intake Agent", StateCode: "NEW",
	}, tags...)
	require.NoError(t, err)
	_, err = workflow.ReportAssignment(ctx, operon.Assignment{
		EventCorrelationID: "assignment-1", CaseCorrelationID: "case-1", OccurredAt: occurredAt,
		ActorExternalID: "intake-agent", ActorName: "Intake Agent",
		QueueOperation: operon.AssignmentSet, QueueExternalID: "review-queue", QueueName: "Clinical Review",
		AssigneeOperation: operon.AssignmentSet, AssigneeExternalID: "reviewer", AssigneeName: "Clinical Reviewer",
	}, tags...)
	require.NoError(t, err)
	_, err = workflow.ReportDecision(ctx, operon.Decision{
		EventCorrelationID: "decision-1", CaseCorrelationID: "case-1", OccurredAt: occurredAt,
		ActorExternalID: "reviewer", ActorName: "Clinical Reviewer", DecisionCode: "APPROVE",
	}, tags...)
	require.NoError(t, err)
}

func TestWorkflowReportingPreservesAPIErrorWithoutRetry(t *testing.T) {
	request := workflowExchange{
		method: http.MethodPost, uri: "/v2/workstreams/ws/movements", token: "token",
		body: `{"eventCorrelationId":"evt-1","caseCorrelationId":"case-1","occurredAt":"2026-12-07T15:00:00Z","stateCode":"NEW"}`,
	}
	first, retry := request, request
	first.status = http.StatusServiceUnavailable
	first.response = `{"code":"SERVICE_UNAVAILABLE","message":"Observation service unavailable","request_id":"request-1"}`
	retry.status = http.StatusCreated
	retry.response = `{"receiptId":"same-event","status":"accepted"}`
	client, requests := newWorkflowTestClient(t, []operon.Token{{AccessToken: "token", WorkstreamID: "ws"}}, []workflowExchange{first, retry})
	workflow := client.Workstream()
	opening := operon.Movement{
		EventCorrelationID: "evt-1", CaseCorrelationID: "case-1",
		OccurredAt: time.Date(2026, 12, 7, 15, 0, 0, 0, time.UTC), StateCode: "NEW",
	}
	receipt, err := workflow.ReportMovement(t.Context(), opening)
	require.Nil(t, receipt)
	var apiErr *operon.APIError
	require.ErrorAs(t, err, &apiErr)
	require.Equal(t, http.StatusServiceUnavailable, apiErr.StatusCode)
	require.Equal(t, "SERVICE_UNAVAILABLE", apiErr.Code)
	require.Equal(t, "Observation service unavailable", apiErr.Message)
	require.Equal(t, "request-1", apiErr.RequestID)
	require.Equal(t, int32(1), requests.Load(), "only the caller may retry this write")

	receipt, err = workflow.ReportMovement(t.Context(), opening)
	require.NoError(t, err)
	require.Equal(t, "same-event", receipt.ReceiptID)
}

func TestWorkflowReceiptRequiresWorkstreamScope(t *testing.T) {
	client, _ := newWorkflowTestClient(t, []operon.Token{{AccessToken: "token"}}, []workflowExchange{
		{
			method: http.MethodGet, uri: "/v2/workstreams/explicit%2Fscope/receipts/receipt%2F1", token: "token",
			status: http.StatusOK, response: `{"receiptId":"receipt/1","status":"published"}`,
		},
	})
	ctx := t.Context()
	result, err := client.GetObservationReceipt(ctx, "receipt/1", "  ")
	require.ErrorContains(t, err, "workstream ID is required")
	require.Nil(t, result)
	result, err = client.GetObservationReceipt(ctx, "receipt/1", "", " explicit/scope ")
	require.NoError(t, err)
	require.Equal(t, "receipt/1", result.ReceiptID)
	require.Equal(t, operon.ObservationPublished, result.Status)
}
