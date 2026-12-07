package cloud.operon.sdk;

import com.fasterxml.jackson.annotation.JsonAlias;
import com.fasterxml.jackson.annotation.JsonProperty;

import java.util.List;

/**
 * Participant projection used in reference datasets.
 */
public record ParticipantSummary(
    String id,
    String did,
    String name,
    String status,
    String customerId,
    @JsonProperty("workstreamId") @JsonAlias("channelId") String workstreamId,
    String workstreamName,
    List<String> stateIds
) {
    public ParticipantSummary(
        String id, String did, String name, String status, String customerId, String workstreamId, String workstreamName
    ) {
        this(id, did, name, status, customerId, workstreamId, workstreamName, null);
    }

    /**
     * Legacy alias for compatibility with old channel terminology.
     */
    public String channelId() {
        return workstreamId;
    }
}
