package cloud.operon.sdk;

import com.fasterxml.jackson.annotation.JsonInclude;

import java.time.Instant;

/** Changes the queue or assignee. A dimension with no operation keeps its current value. */
@JsonInclude(JsonInclude.Include.NON_EMPTY)
public record Assignment(
    String eventCorrelationId,
    String caseCorrelationId,
    Instant occurredAt,
    String actorResourceId,
    String actorExternalId,
    String actorName,
    Long activeTimeSeconds,
    AssignmentOperation queueOperation,
    String queueResourceId,
    String queueExternalId,
    String queueName,
    AssignmentOperation assigneeOperation,
    String assigneeResourceId,
    String assigneeExternalId,
    String assigneeName
) {
    public Assignment {
        if (eventCorrelationId != null && eventCorrelationId.isBlank()) {
            eventCorrelationId = null;
        }
    }

    public static Builder builder(String caseCorrelationId, Instant occurredAt) {
        return new Builder(caseCorrelationId, occurredAt);
    }

    public static final class Builder extends WorkflowEventBuilder<Builder> {
        private AssignmentOperation queueOperation;
        private String queueResourceId;
        private String queueExternalId;
        private String queueName;
        private AssignmentOperation assigneeOperation;
        private String assigneeResourceId;
        private String assigneeExternalId;
        private String assigneeName;

        private Builder(String caseCorrelationId, Instant occurredAt) {
            super(caseCorrelationId, occurredAt);
        }

        @Override
        Builder self() {
            return this;
        }

        public Builder queueOperation(AssignmentOperation value) {
            queueOperation = value;
            return this;
        }

        public Builder queueResourceId(String value) {
            queueResourceId = value;
            return this;
        }

        public Builder queueExternalId(String value) {
            queueExternalId = value;
            return this;
        }

        public Builder queueName(String value) {
            queueName = value;
            return this;
        }

        public Builder assigneeOperation(AssignmentOperation value) {
            assigneeOperation = value;
            return this;
        }

        public Builder assigneeResourceId(String value) {
            assigneeResourceId = value;
            return this;
        }

        public Builder assigneeExternalId(String value) {
            assigneeExternalId = value;
            return this;
        }

        public Builder assigneeName(String value) {
            assigneeName = value;
            return this;
        }

        public Assignment build() {
            return new Assignment(
                eventCorrelationId, caseCorrelationId, occurredAt,
                actorResourceId, actorExternalId, actorName, activeTimeSeconds,
                queueOperation, queueResourceId, queueExternalId, queueName,
                assigneeOperation, assigneeResourceId, assigneeExternalId, assigneeName
            );
        }
    }
}
