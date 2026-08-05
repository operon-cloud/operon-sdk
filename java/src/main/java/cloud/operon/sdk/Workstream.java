package cloud.operon.sdk;

import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.function.Function;

/**
 * Workstream configuration entity returned by Operon APIs.
 */
public record Workstream(
    String id,
    Instant createdAt,
    Instant updatedAt,
    String createdBy,
    String updatedBy,
    Integer version,
    String customerId,
    String workspaceId,
    String name,
    String description,
    String mode,
    String type,
    String status,
    List<WorkstreamState> states,
    String defaultStateId,
    List<String> interactionIds,
    String hcsTestTopicId,
    String hcsLiveTopicId
) {
    public Workstream {
        states = states == null ? List.of() : List.copyOf(states);
        interactionIds = interactionIds == null ? List.of() : List.copyOf(interactionIds);
    }

    public Optional<WorkstreamState> findState(String id) {
        return find(id, WorkstreamState::id);
    }

    public Optional<WorkstreamState> findStateByName(String name) {
        return find(name, WorkstreamState::name);
    }

    public Optional<WorkstreamState> findStateBySourceCode(String sourceCode) {
        return find(sourceCode, WorkstreamState::sourceCode);
    }

    public Optional<WorkstreamState> defaultState() {
        return findState(defaultStateId);
    }

    public List<WorkstreamState> activeStates() {
        return states.stream()
            .filter(state -> normalized(state.status()).equals("active"))
            .toList();
    }

    private Optional<WorkstreamState> find(
        String value,
        Function<WorkstreamState, String> selector
    ) {
        String needle = normalized(value);
        return needle.isEmpty()
            ? Optional.empty()
            : states.stream()
                .filter(state -> normalized(selector.apply(state)).equals(needle))
                .findFirst();
    }

    private static String normalized(String value) {
        return value == null ? "" : value.trim().toLowerCase(Locale.ROOT);
    }
}
