package cloud.operon.sdk;

import com.fasterxml.jackson.annotation.JsonProperty;

/** A queue or assignee change. */
public enum AssignmentOperation {
    /** Assign to the supplied Resource ID or external ID. */
    @JsonProperty("set")
    SET,

    /** Remove the assignment. Leave its ID and name unset. */
    @JsonProperty("clear")
    CLEAR
}
