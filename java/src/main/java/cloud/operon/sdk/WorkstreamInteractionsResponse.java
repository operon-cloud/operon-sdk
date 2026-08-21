package cloud.operon.sdk;

import java.util.List;
import java.util.Locale;
import java.util.Optional;

/**
 * Response wrapper for workstream interactions endpoint.
 */
public record WorkstreamInteractionsResponse(
    List<WorkstreamInteraction> interactions,
    int totalCount,
    int page,
    int pageSize,
    boolean hasMore
) {
    public WorkstreamInteractionsResponse {
        interactions = interactions == null ? List.of() : List.copyOf(interactions);
    }

    public Optional<WorkstreamInteraction> findInteractionBySourceCode(String sourceCode) {
        String needle = normalized(sourceCode);
        return needle.isEmpty()
            ? Optional.empty()
            : interactions.stream()
                .filter(interaction -> interaction != null)
                .filter(interaction -> normalized(interaction.sourceCode()).equals(needle))
                .findFirst();
    }

    private static String normalized(String value) {
        return value == null ? "" : value.trim().toLowerCase(Locale.ROOT);
    }
}
