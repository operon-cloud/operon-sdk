package cloud.operon.sdk;

import com.fasterxml.jackson.annotation.JsonInclude;

import java.time.Instant;

/** Records an outcome for a case or for an item identified by the source system’s child ID. */
@JsonInclude(JsonInclude.Include.NON_EMPTY)
public record Decision(
    String eventCorrelationId,
    String caseCorrelationId,
    Instant occurredAt,
    String actorResourceId,
    String actorExternalId,
    String actorName,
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
) {
    public Decision {
        if (eventCorrelationId != null && eventCorrelationId.isBlank()) {
            eventCorrelationId = null;
        }
    }

    public static Builder builder(String caseCorrelationId, Instant occurredAt) {
        return new Builder(caseCorrelationId, occurredAt);
    }

    public static final class Builder extends WorkflowEventBuilder<Builder> {
        private String decisionCode;
        private String decisionTypeId;
        private String decisionName;
        private String systemCode;
        private String systemId;
        private String systemName;
        private String reasonCode;
        private String reasonId;
        private String reasonName;
        private String childId;

        private Builder(String caseCorrelationId, Instant occurredAt) {
            super(caseCorrelationId, occurredAt);
        }

        @Override
        Builder self() {
            return this;
        }

        public Builder decisionCode(String value) {
            decisionCode = value;
            return this;
        }

        public Builder decisionTypeId(String value) {
            decisionTypeId = value;
            return this;
        }

        public Builder decisionName(String value) {
            decisionName = value;
            return this;
        }

        public Builder systemCode(String value) {
            systemCode = value;
            return this;
        }

        public Builder systemId(String value) {
            systemId = value;
            return this;
        }

        public Builder systemName(String value) {
            systemName = value;
            return this;
        }

        public Builder reasonCode(String value) {
            reasonCode = value;
            return this;
        }

        public Builder reasonId(String value) {
            reasonId = value;
            return this;
        }

        public Builder reasonName(String value) {
            reasonName = value;
            return this;
        }

        public Builder childId(String value) {
            childId = value;
            return this;
        }

        public Decision build() {
            return new Decision(
                eventCorrelationId, caseCorrelationId, occurredAt,
                actorResourceId, actorExternalId, actorName, activeTimeSeconds,
                decisionCode, decisionTypeId, decisionName,
                systemCode, systemId, systemName,
                reasonCode, reasonId, reasonName,
                childId
            );
        }
    }
}
