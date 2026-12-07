package cloud.operon.sdk.catalog;

import java.util.List;

public record Participant(
    String id,
    String did,
    String name,
    String status,
    String customerId,
    String workstreamId,
    String workstreamName,
    List<String> stateIds
) {
    public Participant(
        String id, String did, String name, String status, String customerId, String workstreamId, String workstreamName
    ) {
        this(id, did, name, status, customerId, workstreamId, workstreamName, null);
    }

    public Participant {
        stateIds = stateIds == null ? null : List.copyOf(stateIds);
    }
}
