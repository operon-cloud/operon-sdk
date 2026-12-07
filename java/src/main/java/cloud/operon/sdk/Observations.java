package cloud.operon.sdk;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.core.JsonGenerator;
import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonToken;
import com.fasterxml.jackson.databind.DeserializationContext;
import com.fasterxml.jackson.databind.JsonDeserializer;
import com.fasterxml.jackson.databind.JsonSerializer;
import com.fasterxml.jackson.databind.SerializerProvider;
import com.fasterxml.jackson.databind.annotation.JsonDeserialize;
import com.fasterxml.jackson.databind.annotation.JsonSerialize;

import java.io.IOException;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/** Typed payloads for recording and discovering Workstream Observations. */
public final class Observations {
    private Observations() {}

    public record ObservationSourceValue(
        String sourceCode,
        String sourceName
    ) {}

    public record ObservationActor(
        String externalId,
        String displayName
    ) {}

    public record MovementRequest(
        String sourceEventId,
        String caseCorrelationId,
        Instant occurredAt,
        Long sourceSequence,
        Long activeTimeSeconds,
        ObservationActor actor,
        ObservationSourceValue state,
        ObservationSourceValue previousState,
        ObservationSourceValue reason
    ) {}

    public record AssignmentRequest(
        String sourceEventId,
        String caseCorrelationId,
        Instant occurredAt,
        Long sourceSequence,
        Long activeTimeSeconds,
        ObservationActor actor,
        String operation,
        ObservationActor assignee
    ) {}

    public record DecisionRequest(
        String sourceEventId,
        String caseCorrelationId,
        Instant occurredAt,
        Long sourceSequence,
        Long activeTimeSeconds,
        ObservationActor actor,
        ObservationSourceValue decision,
        ObservationSourceValue reason,
        ObservationSourceValue state
    ) {}

    public record FlatMovementRequest(
        String eventCorrelationId,
        String caseCorrelationId,
        Instant occurredAt,
        String actorResourceId,
        Long activeTimeSeconds,
        String stateCode,
        String stateId,
        String stateName,
        String systemCode,
        String systemId,
        String systemName,
        String reasonCode,
        String reasonId,
        String reasonName
    ) {}

    public record FlatAssignmentRequest(
        String eventCorrelationId,
        String caseCorrelationId,
        Instant occurredAt,
        String actorResourceId,
        Long activeTimeSeconds,
        String queueOperation,
        String queueResourceId,
        String assigneeOperation,
        String assigneeResourceId
    ) {}

    public record FlatDecisionRequest(
        String eventCorrelationId,
        String caseCorrelationId,
        Instant occurredAt,
        String actorResourceId,
        Long activeTimeSeconds,
        String decisionCode,
        String decisionTypeId,
        String decisionName,
        String systemCode,
        String systemId,
        String systemName,
        String reasonCode,
        String reasonId,
        String reasonName,
        String childId
    ) {}

    public record ObservationReceipt(
        String receiptId,
        String sourceEventId,
        String caseCorrelationId,
        String status,
        Instant acceptedAt,
        String failureCode,
        String caseId
    ) {
        public ObservationReceipt(
            String receiptId, String sourceEventId, String caseCorrelationId, String status,
            Instant acceptedAt, String failureCode
        ) {
            this(receiptId, sourceEventId, caseCorrelationId, status, acceptedAt, failureCode, null);
        }
    }

    public record ObservationCapabilities(
        boolean movements,
        boolean assignments,
        boolean decisions,
        boolean risks,
        boolean slaTracking
    ) {}

    public record ObservationCatalogEntry(
        String sourceCode,
        String sourceName,
        String displayName,
        String sourceSystem,
        String status,
        String id
    ) {
        public ObservationCatalogEntry(
            String sourceCode, String sourceName, String displayName, String sourceSystem, String status
        ) {
            this(sourceCode, sourceName, displayName, sourceSystem, status, null);
        }
    }

    public record ObservationSystemCatalogEntry(
        String id,
        String sourceCode,
        String sourceName,
        String displayName,
        String sourceSystem,
        String status,
        List<String> stateIds
    ) {}

    public record ObservationConfiguration(
        String workstreamId,
        String operationMode,
        ObservationCapabilities capabilities,
        List<ObservationCatalogEntry> states,
        List<ObservationCatalogEntry> movementReasons,
        List<ObservationCatalogEntry> decisionTypes,
        List<ObservationCatalogEntry> decisionReasons,
        List<ObservationSystemCatalogEntry> systems
    ) {
        public ObservationConfiguration(
            String workstreamId, String operationMode, ObservationCapabilities capabilities,
            List<ObservationCatalogEntry> states, List<ObservationCatalogEntry> movementReasons,
            List<ObservationCatalogEntry> decisionTypes, List<ObservationCatalogEntry> decisionReasons
        ) {
            this(workstreamId, operationMode, capabilities, states, movementReasons, decisionTypes, decisionReasons, List.of());
        }

        public ObservationConfiguration {
            systems = systems == null ? List.of() : systems;
        }

        /** Resolves mapped states in System order, skipping unknown State IDs. */
        public List<ObservationCatalogEntry> statesForSystem(String systemId) {
            return Observations.statesForSystem(systemId, states, systems);
        }
    }

    static List<ObservationCatalogEntry> statesForSystem(
        String systemId, List<ObservationCatalogEntry> states, List<ObservationSystemCatalogEntry> systems
    ) {
        if (systemId == null || systemId.isEmpty() || states == null || systems == null) {
            return List.of();
        }
        for (var system : systems) {
            if (systemId.equals(system.id())) {
                if (system.stateIds() == null || system.stateIds().isEmpty()) {
                    return List.of();
                }
                Map<String, ObservationCatalogEntry> byId = new HashMap<>();
                for (var state : states) {
                    if (state.id() != null && !state.id().isEmpty()) {
                        byId.put(state.id(), state);
                    }
                }
                return system.stateIds().stream().map(byId::get).filter(Objects::nonNull).toList();
            }
        }
        return List.of();
    }

    public record ObservationResource(
        String resourceId,
        String externalId,
        String externalSource,
        String displayName
    ) {}

    /** Distinguishes an omitted resource ID, an explicit clear, and a saved Resource ID. */
    @JsonDeserialize(using = ObservationCaseResourceId.Decoder.class)
    @JsonSerialize(using = ObservationCaseResourceId.Encoder.class)
    public record ObservationCaseResourceId(boolean present, String id) {
        static final class Decoder extends JsonDeserializer<ObservationCaseResourceId> {
            @Override
            public ObservationCaseResourceId deserialize(JsonParser parser, DeserializationContext context) throws IOException {
                if (!parser.hasToken(JsonToken.VALUE_STRING)) {
                    return context.reportInputMismatch(ObservationCaseResourceId.class, "expected a Resource ID string or null");
                }
                return new ObservationCaseResourceId(true, parser.getText());
            }

            @Override
            public ObservationCaseResourceId getNullValue(DeserializationContext context) {
                return new ObservationCaseResourceId(true, null);
            }

            @Override
            public ObservationCaseResourceId getAbsentValue(DeserializationContext context) {
                return new ObservationCaseResourceId(false, null);
            }
        }

        static final class Encoder extends JsonSerializer<ObservationCaseResourceId> {
            @Override
            public boolean isEmpty(SerializerProvider provider, ObservationCaseResourceId value) {
                return !value.present();
            }

            @Override
            public void serialize(ObservationCaseResourceId value, JsonGenerator generator, SerializerProvider provider) throws IOException {
                if (value.id() == null) {
                    generator.writeNull();
                } else {
                    generator.writeString(value.id());
                }
            }
        }
    }

    public record ObservationCaseSummary(
        String id,
        String correlationId,
        String state,
        String lastKnownStateId,
        String lastKnownStateCode,
        String lastKnownStateLabel,
        String systemId,
        String systemCode,
        String systemName,
        @JsonInclude(JsonInclude.Include.NON_EMPTY) ObservationCaseResourceId queueResourceId,
        @JsonInclude(JsonInclude.Include.NON_EMPTY) ObservationCaseResourceId assigneeResourceId,
        Instant lastActivityAt
    ) {}

    public record ObservationDecisionMetadata(
        String kind,
        String decisionTypeId,
        String decisionReasonId,
        String decisionCode,
        String decisionName,
        String decisionReasonCode,
        String decisionReasonName,
        String previousDecisionCode,
        String previousDecisionName,
        String previousDecisionReasonCode,
        String previousDecisionReasonName,
        String stateId,
        String stateCode,
        String stateName,
        String childId,
        String sourceSystem,
        String eventCorrelationId,
        String sourceEventId,
        String sourceReference
    ) {}

    public record ObservationHistoryEvent(
        String eventId,
        Instant timestamp,
        String type,
        String timelineKind,
        String description,
        String state,
        String stateKey,
        String previousState,
        String fromStateId,
        String toStateId,
        String movementDirection,
        String assignmentOperation,
        String actor,
        String actorType,
        String actorCategory,
        String actorExternalId,
        String actorExternalDisplayName,
        String actorExternalSource,
        String assigneeExternalId,
        String assigneeExternalDisplayName,
        String assigneeExternalSource,
        String decisionType,
        ObservationDecisionMetadata decisionMetadata,
        Long activeTimeSeconds,
        String activeTimeSource,
        Double durationMinutes
    ) {}

    public record ObservationCaseStateSource(String id, String sourceCode, String sourceName) {}

    public record ObservationCaseDetail(
        String caseId,
        String correlationId,
        String externalRef,
        String currentState,
        ObservationCaseStateSource currentStateSource,
        Instant currentStateSince,
        Instant createdAt,
        Instant lastTouchAt,
        List<ObservationHistoryEvent> stateHistory
    ) {}

    record ResourcesResponse(List<ObservationResource> resources) {}
    record CasesResponse(List<ObservationCaseSummary> cases) {}
    record HistoryResponse(@com.fasterxml.jackson.annotation.JsonProperty("case") ObservationCaseDetail detail) {}
}
