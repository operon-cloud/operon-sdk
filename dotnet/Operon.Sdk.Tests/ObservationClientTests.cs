#pragma warning disable xUnit1031
using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Operon.Sdk.Errors;
using Operon.Sdk.Models;
using Operon.Sdk.Tests.Helpers;
using Xunit;

namespace Operon.Sdk.Tests;

public sealed class ObservationClientTests
{
    private const string WorkstreamPath = "/custom/client-api/v2/workstreams/ws%2Fone";
    private const string EventTime = "2026-12-01T14:09:00-05:00";
    private const string AcceptedAt = "2026-12-01T19:10:00Z";
    private static readonly Uri BaseUri = new("https://example.test/custom/client-api");
    private static readonly Uri TokenUri = new("https://auth.example.test/oauth2/token");
    private static readonly string WorkstreamToken = BuildToken();

    [Fact]
    public async Task WorkstreamReportsScopedActivityWithOptionalEventIdsAndTags()
    {
        var handler = new StubHttpMessageHandler();
        await using var client = CreateClient(handler);
        var workstream = client.Workstream;
        Enqueue(handler, HttpMethod.Post, WorkstreamPath + "/movements", """
            {"caseCorrelationId":"case-1","occurredAt":"2026-12-01T14:09:00-05:00","eventCorrelationId":"OPEN",
             "stateCode":"DRAFT","stateName":"Draft","actorExternalId":"author","actorName":"Maya Patel",
             "tags":["lineOfBusiness:Services","customerCategory:Enterprise"]}
            """, HttpStatusCode.Accepted,
            """{"receiptId":"opening","sourceEventId":"OPEN","caseCorrelationId":"case-1","caseId":"platform-1","acceptedAt":"2026-12-01T19:10:00Z","status":"accepted"}""");
        EnqueueWrite(handler, "movements", """
            {"caseCorrelationId":"case-1","occurredAt":"2026-12-01T14:09:00-05:00","stateId":"state-1","activeTimeSeconds":0}
            """, "generated-movement", "move");
        EnqueueWrite(handler, "assignments", """
            {"caseCorrelationId":"case-1","occurredAt":"2026-12-01T14:09:00-05:00","queueOperation":"set",
             "queueExternalId":"review","queueName":"Review queue","assigneeOperation":"set","assigneeExternalId":"r-1",
             "assigneeName":"Elena Ruiz","actorExternalId":"c-1","actorName":"Daniel Brooks","tags":["priority:expedited"]}
            """, "generated-assignment", "assign");
        Enqueue(handler, HttpMethod.Post, WorkstreamPath + "/decisions", """
            {"caseCorrelationId":"case-1","occurredAt":"2026-12-01T14:09:00-05:00","eventCorrelationId":" ",
             "decisionCode":"APPROVED","decisionName":"Approved","reasonCode":"MET","childId":"line-1","tags":["review:complete"]}
            """, HttpStatusCode.BadRequest,
            """{"code":"INVALID_INPUT","message":"Invalid event ID","request_id":"req-decision"}""");

        var time = DateTimeOffset.Parse(EventTime, CultureInfo.InvariantCulture);
        var opening = await workstream.CreateCaseAsync(new Movement
        {
            CaseCorrelationId = "case-1", OccurredAt = time, EventCorrelationId = "OPEN",
            StateCode = "DRAFT", StateName = "Draft", ActorExternalId = "author", ActorName = "Maya Patel"
        }, ["lineOfBusiness:Services", "customerCategory:Enterprise"]);
        Assert.Equal("platform-1", opening.CaseId);
        Assert.Equal("OPEN", opening.SourceEventId);
        var movement = await workstream.ReportMovementAsync(new Movement
        {
            CaseCorrelationId = "case-1", OccurredAt = time, StateId = "state-1", ActiveTimeSeconds = 0
        }, []);
        Assert.Equal("generated-movement", movement.SourceEventId);
        Assert.Null(movement.CaseId);
        var assignment = await workstream.ReportAssignmentAsync(new Assignment
        {
            CaseCorrelationId = "case-1", OccurredAt = time, EventCorrelationId = "",
            QueueOperation = ObservationAssignmentOperation.Set, QueueExternalId = "review", QueueName = "Review queue",
            AssigneeOperation = ObservationAssignmentOperation.Set, AssigneeExternalId = "r-1", AssigneeName = "Elena Ruiz",
            ActorExternalId = "c-1", ActorName = "Daniel Brooks"
        }, ["priority:expedited"]);
        Assert.Equal("generated-assignment", assignment.SourceEventId);
        var decision = new Decision
        {
            CaseCorrelationId = "case-1", OccurredAt = time, EventCorrelationId = " ", ChildId = "line-1",
            DecisionCode = "APPROVED", DecisionName = "Approved", ReasonCode = "MET"
        };
        var error = await Assert.ThrowsAsync<OperonApiException>(
            () => workstream.ReportDecisionAsync(decision, ["review:complete"]));
        Assert.Equal(HttpStatusCode.BadRequest, error.StatusCode);
        Assert.Equal("INVALID_INPUT", error.Code);
        Assert.Equal("req-decision", error.RequestId);
    }

    [Fact]
    public async Task WorkstreamReadsConfigurationAndLooksUpAnExactSourceCorrelationId()
    {
        var handler = new StubHttpMessageHandler();
        await using var client = CreateClient(handler);
        var workstream = client.Workstream;
        EnqueueGet(handler, WorkstreamPath + "/configuration", """
            {"workstreamId":"ws/one","name":"Request review",
             "capabilities":{"movements":true,"assignments":true,"decisions":true,"risks":false,"slaTracking":true},
             "states":[{"id":"draft","sourceName":"Draft","displayName":"Draft"}],
             "systems":[{"id":"intake","sourceName":"Intake","displayName":"Intake","stateIds":["draft"]}],
             "movementReasons":[],"decisionTypes":[],"decisionReasons":[],
             "resources":[{"resourceId":"reviewer","externalId":"reviewer-1"}]}
            """);
        Enqueue(handler, HttpMethod.Post, WorkstreamPath + "/cases/lookup",
            """{"correlationId":"source /? # "}""", HttpStatusCode.OK,
            """{"id":"platform-1","correlationId":"source /? # ","lastActivityAt":"2026-12-01T19:10:00Z"}""");
        const string missingCase = """{"code":"NOT_FOUND","message":"Case not found"}""";
        EnqueueGet(handler, WorkstreamPath + "/cases/missing", missingCase, HttpStatusCode.NotFound);
        EnqueueGet(handler, WorkstreamPath + "/cases/unknown-workstream",
            """{"code":"NOT_FOUND","message":"Workstream not found"}""", HttpStatusCode.NotFound);

        var configuration = await workstream.GetConfigurationAsync();
        Assert.Equal("Request review", configuration.Name);
        Assert.Equal("reviewer", Assert.Single(configuration.Resources).ResourceId);
        Assert.Equal("draft", Assert.Single(configuration.StatesForSystem("intake")).Id);
        var summary = await workstream.LookupCaseByCorrelationIdAsync("source /? # ");
        Assert.Equal("platform-1", summary.Id);
        Assert.Equal("source /? # ", summary.CorrelationId);
        var caseError = await Assert.ThrowsAsync<OperonApiException>(() => workstream.GetCaseAsync("missing"));
        Assert.Equal(HttpStatusCode.NotFound, caseError.StatusCode);
        var workstreamError = await Assert.ThrowsAsync<OperonApiException>(
            () => client.GetObservationCaseAsync("unknown-workstream"));
        Assert.Equal("Workstream not found", workstreamError.Message);
        Assert.Throws<ValidationException>(() => { _ = workstream.GetCaseAsync(".."); });
    }

    [Fact]
    public async Task FlatAndLegacyWritesPreserveTheirWireContracts()
    {
        var handler = new StubHttpMessageHandler();
        await using var client = CreateClient(handler);
        EnqueueWrite(handler, "movements", """
            {
              "eventCorrelationId":"movement", "caseCorrelationId":"case-1", "occurredAt":"2026-12-01T14:09:00-05:00",
              "stateCode":"REVIEW", "stateId":"state-review", "stateName":"In review",
              "reasonCode":"READY", "reasonId":"reason-ready", "reasonName":"Ready",
              "actorResourceId":"reviewer", "activeTimeSeconds":9223372036854775807
            }
            """, "movement", "r/movement");
        EnqueueWrite(handler, "assignments", """
            {
              "eventCorrelationId":"set-queue", "caseCorrelationId":"case-1", "occurredAt":"2026-12-01T14:09:00-05:00",
              "queueOperation":"set", "queueResourceId":"medical-review", "assigneeOperation":"clear", "activeTimeSeconds":0
            }
            """, "set-queue", "r-queue");
        EnqueueWrite(handler, "assignments", """
            {
              "eventCorrelationId":"set-assignee", "caseCorrelationId":"case-1", "occurredAt":"2026-12-01T14:09:00-05:00",
              "assigneeOperation":"set", "assigneeResourceId":"reviewer"
            }
            """, "set-assignee", "r-assignee");
        EnqueueWrite(handler, "decisions", """
            {
              "eventCorrelationId":"decision", "caseCorrelationId":"case-1", "occurredAt":"2026-12-01T14:09:00-05:00",
              "decisionCode":"UNCONFIGURED_SOURCE_CODE", "decisionName":"Approval",
              "systemCode":"did:operon:system", "systemId":"system-1", "systemName":"Review",
              "reasonCode":"CRITERIA_MET", "childId":"service-line-1"
            }
            """, "decision", "r-decision");
        EnqueueWrite(handler, "movements", """
            {
              "sourceEventId":"legacy-movement", "caseCorrelationId":"case-1", "occurredAt":"2026-12-01T14:09:00-05:00",
              "state":{"sourceCode":"REVIEW"}, "previousState":{"sourceName":"Intake"}, "reason":{"sourceCode":"READY"},
              "sourceSequence":0, "actor":{"externalId":"source-reviewer","displayName":"Reviewer"}
            }
            """, "legacy-movement", "r-legacy-movement", HttpStatusCode.Accepted);
        EnqueueWrite(handler, "assignments", """
            {
              "sourceEventId":"legacy-set", "caseCorrelationId":"case-1", "occurredAt":"2026-12-01T14:09:00-05:00",
              "operation":"set", "assignee":{"externalId":"source-reviewer"}
            }
            """, "legacy-set", "r-legacy-set", HttpStatusCode.Accepted);
        EnqueueWrite(handler, "assignments", """
            {
              "sourceEventId":"legacy-clear", "caseCorrelationId":"case-1", "occurredAt":"2026-12-01T14:09:00-05:00",
              "operation":"clear"
            }
            """, "legacy-clear", "r-legacy-clear", HttpStatusCode.Accepted);
        EnqueueWrite(handler, "decisions", """
            {
              "sourceEventId":"legacy-decision", "caseCorrelationId":"case-1", "occurredAt":"2026-12-01T14:09:00-05:00",
              "decision":{"sourceName":"Approved"}, "reason":{"sourceCode":"CRITERIA_MET"}, "state":{"sourceName":"Complete"}
            }
            """, "legacy-decision", "r-legacy-decision", HttpStatusCode.Accepted);

        var occurredAt = DateTimeOffset.Parse(EventTime, CultureInfo.InvariantCulture);
        var movement = await client.SubmitFlatMovementAsync(new FlatMovementRequest
        {
            EventCorrelationId = "movement", CaseCorrelationId = "case-1", OccurredAt = occurredAt,
            StateCode = "REVIEW", StateId = "state-review", StateName = "In review",
            ReasonCode = "READY", ReasonId = "reason-ready", ReasonName = "Ready",
            ActorResourceId = "reviewer", ActiveTimeSeconds = long.MaxValue
        });
        Assert.Equal("r/movement", movement.ReceiptId);
        Assert.Equal("movement", movement.SourceEventId);
        Assert.Equal("case-1", movement.CaseCorrelationId);
        Assert.Equal(DateTimeOffset.Parse(AcceptedAt, CultureInfo.InvariantCulture), movement.AcceptedAt);
        Assert.Equal("accepted", movement.Status);

        var queue = await client.SubmitFlatAssignmentAsync(new FlatAssignmentRequest
        {
            EventCorrelationId = "set-queue", CaseCorrelationId = "case-1", OccurredAt = occurredAt,
            QueueOperation = ObservationAssignmentOperation.Set, QueueResourceId = "medical-review",
            AssigneeOperation = ObservationAssignmentOperation.Clear, ActiveTimeSeconds = 0
        });
        Assert.Equal("r-queue", queue.ReceiptId);
        var assignee = await client.SubmitFlatAssignmentAsync(new FlatAssignmentRequest
        {
            EventCorrelationId = "set-assignee", CaseCorrelationId = "case-1", OccurredAt = occurredAt,
            AssigneeOperation = ObservationAssignmentOperation.Set, AssigneeResourceId = "reviewer"
        });
        Assert.Equal("r-assignee", assignee.ReceiptId);
        var decision = await client.SubmitFlatDecisionAsync(new FlatDecisionRequest
        {
            EventCorrelationId = "decision", CaseCorrelationId = "case-1", OccurredAt = occurredAt,
            DecisionCode = "UNCONFIGURED_SOURCE_CODE", DecisionName = "Approval", ReasonCode = "CRITERIA_MET",
            SystemCode = "did:operon:system", SystemId = "system-1", SystemName = "Review", ChildId = "service-line-1"
        });
        Assert.Equal("r-decision", decision.ReceiptId);

        var legacyMovement = await client.SubmitMovementAsync(new MovementRequest
        {
            SourceEventId = "legacy-movement", CaseCorrelationId = "case-1", OccurredAt = occurredAt, SourceSequence = 0,
            State = new ObservationSourceValue { SourceCode = "REVIEW" },
            PreviousState = new ObservationSourceValue { SourceName = "Intake" },
            Reason = new ObservationSourceValue { SourceCode = "READY" },
            Actor = new ObservationActor { ExternalId = "source-reviewer", DisplayName = "Reviewer" }
        });
        Assert.Equal("r-legacy-movement", legacyMovement.ReceiptId);
        var legacyAssignment = new AssignmentRequest
        {
            SourceEventId = "legacy-set", CaseCorrelationId = "case-1", OccurredAt = occurredAt, Operation = "set",
            Assignee = new ObservationActor { ExternalId = "source-reviewer" }
        };
        Assert.Equal("r-legacy-set", (await client.SubmitAssignmentAsync(legacyAssignment)).ReceiptId);
        Assert.Equal("r-legacy-clear", (await client.SubmitAssignmentAsync(legacyAssignment with
        {
            SourceEventId = "legacy-clear", Operation = "clear", Assignee = null
        })).ReceiptId);
        var legacyDecision = await client.SubmitDecisionAsync(new DecisionRequest
        {
            SourceEventId = "legacy-decision", CaseCorrelationId = "case-1", OccurredAt = occurredAt,
            Decision = new ObservationSourceValue { SourceName = "Approved" },
            Reason = new ObservationSourceValue { SourceCode = "CRITERIA_MET" },
            State = new ObservationSourceValue { SourceName = "Complete" }
        });
        Assert.Equal("r-legacy-decision", legacyDecision.ReceiptId);
    }

    [Fact]
    public async Task ObservationConfigurationResolvesExactSameResponseStateIds()
    {
        var handler = new StubHttpMessageHandler();
        await using var client = CreateClient(handler);
        EnqueueGet(handler, WorkstreamPath + "/configuration", """
            {
              "workstreamId":"ws/one",
              "capabilities":{"movements":true,"assignments":true,"decisions":true,"risks":false,"slaTracking":true},
              "states":[
                {"id":"state-intake","sourceCode":"INTAKE","sourceName":"Intake","displayName":"Intake"},
                {"id":"state-review","sourceCode":"REVIEW","sourceName":"In review","displayName":"Review","sourceSystem":"UM","status":"active"},
                {"sourceName":"Unassigned","displayName":"Unassigned"}
              ],
              "decisionTypes":[{"id":"decision-approve","sourceCode":"APPROVE","sourceName":"Approve","displayName":"Approve"}],
              "movementReasons":[],"decisionReasons":[],
              "systems":[
                {"id":"system-1","sourceCode":"did:operon:system","sourceName":"UM","displayName":"UM",
                 "stateIds":["state-review","state-unknown","REVIEW","STATE-INTAKE","","state-intake","state-intake"]},
                {"id":"system-omitted","sourceName":"No mapping","displayName":"No mapping"},
                {"id":"system-empty","sourceName":"Empty","displayName":"Empty","stateIds":[]},
                {"id":"system-unknown","sourceName":"Unknown","displayName":"Unknown","stateIds":["id-from-other-config"]}
              ]
            }
            """);

        var config = await client.GetObservationConfigurationAsync();
        Assert.Equal("ws/one", config.WorkstreamId);
        Assert.Equal("observation", config.OperationMode);
        Assert.True(config.Capabilities.SlaTracking);
        Assert.Empty(config.MovementReasons);
        Assert.Empty(config.DecisionReasons);
        Assert.Equal("decision-approve", Assert.Single(config.DecisionTypes).Id);
        Assert.Equal("did:operon:system", config.Systems[0].SourceCode);
        Assert.Equal(new[] { "state-review", "state-unknown", "REVIEW", "STATE-INTAKE", "", "state-intake", "state-intake" },
            config.Systems[0].StateIds);
        Assert.Null(config.Systems[1].StateIds);
        Assert.Empty(config.Systems[2].StateIds!);
        Assert.Equal(new[] { config.States[1], config.States[0], config.States[0] }, config.StatesForSystem("system-1"));
        Assert.Equal("UM", config.States[1].SourceSystem);
        Assert.All(new[] { "SYSTEM-1", " system-1 ", "did:operon:system", "UM", "", "system-omitted", "system-empty", "system-unknown" },
            id => Assert.Empty(config.StatesForSystem(id)));
    }

    [Fact]
    public async Task ObservationReadsPreserveOwnershipAndHistory()
    {
        var handler = new StubHttpMessageHandler();
        await using var client = CreateClient(handler);
        EnqueueGet(handler, "/custom/client-api/v2/workstreams/explicit%20scope/resources", """
            {"resources":[{"resourceId":"resource-1","externalId":"reviewer-1","externalSource":"UM","displayName":"Reviewer"}]}
            """);
        EnqueueGet(handler, WorkstreamPath + "/cases", """
            {"cases":[
              {"id":"case+& #","correlationId":"source-1","state":"Review","lastKnownStateId":"state-review",
               "lastKnownStateCode":"REVIEW","lastKnownStateLabel":"In review","systemId":"system-1","systemCode":"did:operon:system",
               "systemName":"UM","queueResourceId":"queue-1","assigneeResourceId":null,"lastActivityAt":"2026-12-01T19:10:00Z"},
              {"id":"case-2","queueResourceId":null,"lastActivityAt":"2026-12-01T18:10:00Z"},
              {"id":"case-3","assigneeResourceId":"resource-1","lastActivityAt":"2026-12-01T17:10:00Z"}
            ]}
            """);
        EnqueueGet(handler, WorkstreamPath + "/cases/case%2B%26%20%23", """
            {"id":"case+& #","state":"Review","lastActivityAt":"2026-12-01T19:10:00Z"}
            """);
        EnqueueGet(handler, WorkstreamPath + "/cases/missing", """{"code":"NOT_FOUND","message":"Case not found"}""", HttpStatusCode.NotFound);
        EnqueueGet(handler, WorkstreamPath + "/cases/case%2B%26%20%23/history", """
            {
              "case":{
                "caseId":"case+& #","correlationId":"source-1","externalRef":"upstream-1","currentState":"Review",
                "currentStateSource":{"id":"state-review","sourceCode":"REVIEW","sourceName":"In review"},
                "currentStateSince":"2026-12-01T19:09:00Z","createdAt":"2026-12-01T19:09:00Z","lastTouchAt":"2026-12-01T19:10:00Z",
                "stateHistory":[
                  {"eventId":"movement","type":"movement","timelineKind":"state_change","timestamp":"2026-12-01T19:09:00Z",
                   "toStateId":"state-review","stateKey":"state-review","activeTimeSeconds":null},
                  {"eventId":"assignment","type":"assignment","timelineKind":"assignment","timestamp":"2026-12-01T19:09:30Z",
                   "assignmentOperation":"set","assigneeExternalId":"reviewer-1","activeTimeSeconds":0,"durationMinutes":0.5},
                  {"eventId":"decision","type":"decision","timestamp":"2026-12-01T19:10:00Z",
                   "decisionMetadata":{"decisionCode":"APPROVED","decisionTypeId":"type-1","decisionReasonCode":"CRITERIA_MET",
                                       "childId":"service-line-1","eventCorrelationId":"source-decision","previousDecisionCode":"REVIEW"},
                   "activeTimeSeconds":9223372036854775807,"actorExternalId":"reviewer-1"}
                ]
              }
            }
            """);

        var resource = Assert.Single(await client.ListObservationResourcesAsync(" explicit scope "));
        Assert.Equal("resource-1", resource.ResourceId);
        Assert.Equal("reviewer-1", resource.ExternalId);
        Assert.Equal("UM", resource.ExternalSource);
        Assert.Equal("Reviewer", resource.DisplayName);
        var cases = await client.ListObservationCasesAsync();
        Assert.Equal(new[] { "case+& #", "case-2", "case-3" }, cases.Select(item => item.Id));
        Assert.Equal("source-1", cases[0].CorrelationId);
        Assert.Equal("state-review", cases[0].LastKnownStateId);
        Assert.Equal("REVIEW", cases[0].LastKnownStateCode);
        Assert.Equal("In review", cases[0].LastKnownStateLabel);
        Assert.Equal("system-1", cases[0].SystemId);
        Assert.Equal("did:operon:system", cases[0].SystemCode);
        Assert.Equal("UM", cases[0].SystemName);
        Assert.Equal("queue-1", cases[0].QueueResourceId.Value);
        Assert.True(cases[0].QueueResourceId.IsPresent);
        Assert.True(cases[0].AssigneeResourceId.IsPresent);
        Assert.Null(cases[0].AssigneeResourceId.Value);
        Assert.False(cases[1].AssigneeResourceId.IsPresent);
        Assert.True(cases[1].QueueResourceId.IsPresent);
        Assert.Null(cases[1].QueueResourceId.Value);
        Assert.False(cases[2].QueueResourceId.IsPresent);
        Assert.True(cases[2].AssigneeResourceId.IsPresent);
        Assert.Equal("resource-1", cases[2].AssigneeResourceId.Value);

        var options = new JsonSerializerOptions(JsonSerializerDefaults.Web);
        var explicitClear = JsonSerializer.SerializeToElement(cases[1], options);
        Assert.Equal(JsonValueKind.Null, explicitClear.GetProperty("queueResourceId").ValueKind);
        Assert.False(explicitClear.TryGetProperty("assigneeResourceId", out _));
        var knownOwner = JsonSerializer.SerializeToElement(cases[2], options);
        Assert.Equal("resource-1", knownOwner.GetProperty("assigneeResourceId").GetString());
        Assert.False(knownOwner.TryGetProperty("queueResourceId", out _));

        Assert.Equal("case+& #", (await client.GetObservationCaseAsync("case+& #"))?.Id);
        Assert.Null(await client.GetObservationCaseAsync("missing"));
        var history = await client.GetObservationCaseHistoryAsync("case+& #");
        Assert.Equal("case+& #", history.CaseId);
        Assert.Equal("state-review", history.CurrentStateSource?.Id);
        Assert.Equal("REVIEW", history.CurrentStateSource?.SourceCode);
        Assert.Equal(new[] { "movement", "assignment", "decision" }, history.StateHistory.Select(item => item.Type));
        Assert.Equal(new long?[] { null, 0, long.MaxValue }, history.StateHistory.Select(item => item.ActiveTimeSeconds));
        Assert.Equal("state-review", history.StateHistory[0].ToStateId);
        Assert.Equal("set", history.StateHistory[1].AssignmentOperation);
        Assert.Equal(0.5, history.StateHistory[1].DurationMinutes);
        Assert.Equal("reviewer-1", history.StateHistory[1].AssigneeExternalId);
        Assert.Equal("reviewer-1", history.StateHistory[2].ActorExternalId);
        var metadata = Assert.IsType<ObservationDecisionMetadata>(history.StateHistory[2].DecisionMetadata);
        Assert.Equal("APPROVED", metadata.DecisionCode);
        Assert.Equal("type-1", metadata.DecisionTypeId);
        Assert.Equal("service-line-1", metadata.ChildId);
        Assert.Equal("source-decision", metadata.EventCorrelationId);
        Assert.Equal("REVIEW", metadata.PreviousDecisionCode);
    }

    [Fact]
    public async Task ObservationReceiptReadsPreservePublishedAndFailedStatuses()
    {
        var handler = new StubHttpMessageHandler();
        await using var client = CreateClient(handler);
        EnqueueGet(handler, WorkstreamPath + "/receipts/r%2Fmovement", Receipt("movement", "r/movement", "published"));
        EnqueueGet(handler, WorkstreamPath + "/receipts/r-failed", Receipt("decision", "r-failed", "failed", "PUBLISH_FAILED"));

        Assert.Equal("published", (await client.GetObservationReceiptAsync("r/movement")).Status);
        var failed = await client.GetObservationReceiptAsync("r-failed");
        Assert.Equal("failed", failed.Status);
        Assert.Equal("PUBLISH_FAILED", failed.FailureCode);
    }

    [Theory]
    [InlineData(HttpStatusCode.Forbidden, "API_CAPABILITY_REQUIRED", "req-grant")]
    [InlineData(HttpStatusCode.Conflict, "OBSERVATION_CONFLICT", "req-conflict")]
    [InlineData(HttpStatusCode.NotFound, "NOT_FOUND", "req-receipt")]
    [InlineData(HttpStatusCode.UnprocessableEntity, "CASE_HISTORY_TOO_LARGE", "req-history")]
    public async Task ObservationErrorsPreserveStatusCodeRequestIdAndDetails(HttpStatusCode status, string code, string requestId)
    {
        var handler = new StubHttpMessageHandler();
        await using var client = CreateClient(handler);
        var path = status switch
        {
            HttpStatusCode.NotFound => "/receipts/r-unavailable",
            HttpStatusCode.UnprocessableEntity => "/cases/case-1/history",
            _ => "/configuration"
        };
        EnqueueGet(handler, WorkstreamPath + path,
            JsonSerializer.Serialize(new { code, message = "Observation request rejected", request_id = requestId, details = new { scope = "ws/one" } }),
            status);

        var error = await Assert.ThrowsAsync<OperonApiException>(() => status switch
        {
            HttpStatusCode.NotFound => client.GetObservationReceiptAsync("r-unavailable"),
            HttpStatusCode.UnprocessableEntity => client.GetObservationCaseHistoryAsync("case-1"),
            _ => client.GetObservationConfigurationAsync()
        });
        Assert.Equal(status, error.StatusCode);
        Assert.Equal(code, error.Code);
        Assert.Equal("Observation request rejected", error.Message);
        Assert.Equal(requestId, error.RequestId);
        Assert.Equal("ws/one", error.Details!.Value.GetProperty("details").GetProperty("scope").GetString());
    }

    [Fact]
    public async Task ParticipantListsPreserveStateMappingsAcrossClientAndPatPaths()
    {
        var handler = new StubHttpMessageHandler();
        await using var client = CreateClient(handler);
        const string participants = """
            [
              {"id":"system-1","did":"did:operon:system","stateIds":["state-review","state-intake"]},
              {"id":"no-mapping","did":"did:operon:other"},
              {"id":"empty","did":"did:operon:empty","stateIds":[]}
            ]
            """;
        EnqueueGet(handler, "/custom/client-api/v1/interactions", """{"data":[]}""");
        EnqueueGet(handler, "/custom/client-api/v1/participants", "{\"data\":" + participants + "}");
        EnqueueGet(handler, "/custom/client-api/v1/workstreams/ws%2Fone/participants", "{\"participants\":" + participants + "}");
        EnqueueGet(handler, "/custom/client-api/v1/workstreams/ws%2Fone/participants", "{\"participants\":" + participants + "}");

        var reference = (await client.GetParticipantsAsync()).ToDictionary(item => item.Id);
        Assert.Equal(new[] { "state-review", "state-intake" }, reference["system-1"].StateIds);
        Assert.Null(reference["no-mapping"].StateIds);
        Assert.Empty(reference["empty"].StateIds!);
        var scoped = await client.GetWorkstreamParticipantsAsync();
        AssertParticipantStates(scoped);
        using var httpClient = new HttpClient(handler, disposeHandler: false);
        var pat = await PatHelpers.FetchWorkstreamParticipantsAsync(
            new WorkstreamDataConfig { BaseUri = BaseUri, HttpClient = httpClient }, WorkstreamToken);
        AssertParticipantStates(pat);
    }

    private static void AssertParticipantStates(WorkstreamParticipantsResponse response)
    {
        Assert.Equal(new[] { "state-review", "state-intake" }, response.Participants[0].StateIds);
        Assert.Null(response.Participants[1].StateIds);
        Assert.Empty(response.Participants[2].StateIds!);
    }

    private static OperonClient CreateClient(StubHttpMessageHandler handler)
    {
        var config = new OperonConfig("client", "secret", baseUri: BaseUri, tokenUri: TokenUri);
        handler.Enqueue(request =>
        {
            Assert.Equal(HttpMethod.Post, request.Method);
            Assert.Equal(TokenUri, request.RequestUri);
            Assert.Equal("Basic Y2xpZW50OnNlY3JldA==", request.Headers.Authorization?.ToString());
            Assert.Equal("grant_type=client_credentials", request.Content!.ReadAsStringAsync().GetAwaiter().GetResult());
            return StubHttpMessageHandler.Json(HttpStatusCode.OK, new { access_token = WorkstreamToken, expires_in = 300 });
        });
        return new OperonClient(config, new HttpClient(handler));
    }

    private static void EnqueueGet(StubHttpMessageHandler handler, string path, string response,
        HttpStatusCode status = HttpStatusCode.OK)
        => Enqueue(handler, HttpMethod.Get, path, null, status, response);

    private static void EnqueueWrite(StubHttpMessageHandler handler, string resource, string body, string eventId, string receiptId,
        HttpStatusCode status = HttpStatusCode.Created)
        => Enqueue(handler, HttpMethod.Post, WorkstreamPath + "/" + resource, body, status, Receipt(eventId, receiptId, "accepted"));

    private static string Receipt(string eventId, string receiptId, string status, string? failureCode = null)
        => JsonSerializer.Serialize(new { receiptId, sourceEventId = eventId, caseCorrelationId = "case-1", acceptedAt = AcceptedAt, status, failureCode });

    private static void Enqueue(StubHttpMessageHandler handler, HttpMethod method, string path, string? body,
        HttpStatusCode status, string response)
        => handler.Enqueue(request =>
        {
            Assert.Equal(method, request.Method);
            Assert.Equal(path, request.RequestUri!.PathAndQuery);
            Assert.Equal("Bearer " + WorkstreamToken, request.Headers.Authorization?.ToString());
            if (body is null)
            {
                Assert.Null(request.Content);
            }
            else
            {
                Assert.Equal("application/json", request.Content!.Headers.ContentType?.MediaType);
                var actual = request.Content.ReadAsStringAsync().GetAwaiter().GetResult();
                Assert.True(JsonNode.DeepEquals(JsonNode.Parse(body), JsonNode.Parse(actual)),
                    $"Expected {body}, received {actual}");
            }
            return new HttpResponseMessage(status) { Content = new StringContent(response, Encoding.UTF8, "application/json") };
        });

    private static string BuildToken()
    {
        var claims = JsonSerializer.SerializeToUtf8Bytes(new
        {
            sub = "m2m:client", customer_id = "customer", workspace_id = "workspace", workstream_id = "ws/one",
            api_capabilities = new[] { "observations" }
        });
        var payload = Convert.ToBase64String(claims).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        return $"eyJhbGciOiJIUzI1NiJ9.{payload}.signature";
    }
}
