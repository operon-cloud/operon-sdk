package cloud.operon.sdk;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class WorkstreamTest {

    @Test
    void findsStatesWithTrimmedCaseInsensitiveFirstMatchSemantics() {
        WorkstreamState first = new WorkstreamState(
            "state-1", "Open", " active ", "new", true, false
        );
        WorkstreamState second = new WorkstreamState(
            "state-2", " open ", "ACTIVE", " NEW ", false, true
        );
        Workstream workstream = workstream(new ArrayList<>(List.of(first, second)), " state-2 ");

        assertSame(first, workstream.findState(" STATE-1 ").orElseThrow());
        assertSame(first, workstream.findStateByName(" open ").orElseThrow());
        assertSame(first, workstream.findStateBySourceCode(" New ").orElseThrow());
        assertSame(second, workstream.defaultState().orElseThrow());
    }

    @Test
    void returnsNoResultForBlankMissingAndUnconfiguredDefaultLookups() {
        Workstream workstream = workstream(List.of(
            new WorkstreamState("state-1", "Open", "active", null, false, false)
        ), null);

        assertTrue(workstream.findState(" ").isEmpty());
        assertTrue(workstream.findStateByName(null).isEmpty());
        assertTrue(workstream.findStateBySourceCode("missing").isEmpty());
        assertTrue(workstream.defaultState().isEmpty());
    }

    @Test
    void activeStatesPreserveOrderAndDoNotExposeMutableStorage() {
        WorkstreamState first = new WorkstreamState(
            "state-1", "Open", " active ", "new", true, false
        );
        WorkstreamState inactive = new WorkstreamState(
            "state-2", "Paused", "inactive", "paused", false, true
        );
        WorkstreamState third = new WorkstreamState(
            "state-3", "Review", "ACTIVE", "review", false, false
        );
        List<WorkstreamState> supplied = new ArrayList<>(List.of(first, inactive, third));
        Workstream workstream = workstream(supplied, null);
        supplied.clear();

        List<WorkstreamState> active = workstream.activeStates();
        assertEquals(List.of(first, third), active);
        assertThrows(UnsupportedOperationException.class, () -> active.add(inactive));
        assertThrows(UnsupportedOperationException.class, () -> workstream.states().clear());
    }

    @Test
    void normalizesNullCollectionsToImmutableEmptyLists() {
        Workstream workstream = workstream(null, null);

        assertEquals(List.of(), workstream.states());
        assertEquals(List.of(), workstream.interactionIds());
    }

    private static Workstream workstream(List<WorkstreamState> states, String defaultStateId) {
        return new Workstream(
            "workstream-1",
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            "Support",
            null,
            null,
            null,
            "active",
            states,
            defaultStateId,
            null,
            null,
            null
        );
    }
}
