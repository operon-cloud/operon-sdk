package cloud.operon.sdk;

import java.time.Instant;

abstract class WorkflowEventBuilder<B extends WorkflowEventBuilder<B>> {
    final String caseCorrelationId;
    final Instant occurredAt;
    String eventCorrelationId;
    String actorResourceId;
    String actorExternalId;
    String actorName;
    Long activeTimeSeconds;

    WorkflowEventBuilder(String caseCorrelationId, Instant occurredAt) {
        this.caseCorrelationId = caseCorrelationId;
        this.occurredAt = occurredAt;
    }

    abstract B self();

    /** Uses an existing source event ID. Leave unset for Operon to generate one. */
    public final B eventCorrelationId(String value) {
        eventCorrelationId = value;
        return self();
    }

    /** Identifies a saved Operon Resource for the actor. */
    public final B actorResourceId(String value) {
        actorResourceId = value;
        return self();
    }

    /** Identifies the actor using the credential's source system. */
    public final B actorExternalId(String value) {
        actorExternalId = value;
        return self();
    }

    /** Supplies an optional display name for the actor identified by either ID. */
    public final B actorName(String value) {
        actorName = value;
        return self();
    }

    /** Records measured work, including zero seconds. Leave unset if unmeasured. */
    public final B activeTimeSeconds(long value) {
        activeTimeSeconds = value;
        return self();
    }
}
