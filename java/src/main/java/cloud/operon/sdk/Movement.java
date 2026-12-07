package cloud.operon.sdk;

import com.fasterxml.jackson.annotation.JsonInclude;

import java.time.Instant;

/** Records that a case entered a state identified by its source code or platform ID. */
@JsonInclude(JsonInclude.Include.NON_EMPTY)
public record Movement(
    String eventCorrelationId,
    String caseCorrelationId,
    Instant occurredAt,
    String actorResourceId,
    String actorExternalId,
    String actorName,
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
) {
    public Movement {
        if (eventCorrelationId != null && eventCorrelationId.isBlank()) {
            eventCorrelationId = null;
        }
    }

    public static Builder builder(String caseCorrelationId, Instant occurredAt) {
        return new Builder(caseCorrelationId, occurredAt);
    }

    public static final class Builder extends WorkflowEventBuilder<Builder> {
        private String stateCode;
        private String stateId;
        private String stateName;
        private String systemCode;
        private String systemId;
        private String systemName;
        private String reasonCode;
        private String reasonId;
        private String reasonName;

        private Builder(String caseCorrelationId, Instant occurredAt) {
            super(caseCorrelationId, occurredAt);
        }

        @Override
        Builder self() {
            return this;
        }

        public Builder stateCode(String value) {
            stateCode = value;
            return this;
        }

        public Builder stateId(String value) {
            stateId = value;
            return this;
        }

        public Builder stateName(String value) {
            stateName = value;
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

        public Movement build() {
            return new Movement(
                eventCorrelationId, caseCorrelationId, occurredAt,
                actorResourceId, actorExternalId, actorName, activeTimeSeconds,
                stateCode, stateId, stateName,
                systemCode, systemId, systemName,
                reasonCode, reasonId, reasonName
            );
        }
    }
}
