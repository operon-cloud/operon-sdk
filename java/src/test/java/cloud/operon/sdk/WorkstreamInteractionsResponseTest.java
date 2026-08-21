package cloud.operon.sdk;

import cloud.operon.sdk.internal.Json;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

class WorkstreamInteractionsResponseTest {

    @Test
    void decodesSourceCodesAndFindsFirstNormalizedMatchAcrossAllStatuses() throws Exception {
        WorkstreamInteractionsResponse response = Json.mapper().readValue("""
            {
              "interactions":[
                {"id":"missing"},
                {"id":"active-first","status":"active","sourceCode":"  REVIEW  "},
                {"id":"inactive-distinct","status":"inactive","sourceCode":"INACTIVE-REVIEW"},
                {"id":"archived-duplicate","status":"archived","sourceCode":" REVIEW "},
                {"id":"archived-distinct","status":"archived","sourceCode":"ARCHIVE"},
                {"id":"status-missing","sourceCode":"MISSING-STATUS"},
                {"id":"future-status","status":"future","sourceCode":"FUTURE"},
                {"id":"empty","status":"active","sourceCode":""},
                {"id":"whitespace","status":"active","sourceCode":"   "}
              ],
              "totalCount":9,
              "page":1,
              "pageSize":1000,
              "hasMore":false
            }
            """, WorkstreamInteractionsResponse.class);

        assertNull(response.interactions().get(0).sourceCode());
        assertEquals("  REVIEW  ", response.interactions().get(1).sourceCode());
        assertEquals("inactive", response.interactions().get(2).status());
        assertEquals("INACTIVE-REVIEW", response.interactions().get(2).sourceCode());
        assertEquals("archived", response.interactions().get(3).status());
        assertEquals("ARCHIVE", response.interactions().get(4).sourceCode());
        assertNull(response.interactions().get(5).status());
        assertEquals("future", response.interactions().get(6).status());
        assertEquals("", response.interactions().get(7).sourceCode());
        assertEquals("   ", response.interactions().get(8).sourceCode());
        List<WorkstreamInteraction> interactionsBeforeLookup = List.copyOf(response.interactions());
        assertSame(response.interactions().get(1), response.findInteractionBySourceCode(" review ").orElseThrow());
        assertSame(response.interactions().get(2), response.findInteractionBySourceCode(" inactive-review ").orElseThrow());
        assertSame(response.interactions().get(4), response.findInteractionBySourceCode("archive").orElseThrow());
        assertSame(response.interactions().get(5), response.findInteractionBySourceCode("missing-status").orElseThrow());
        assertSame(response.interactions().get(6), response.findInteractionBySourceCode("future").orElseThrow());
        assertTrue(response.findInteractionBySourceCode(null).isEmpty());
        assertTrue(response.findInteractionBySourceCode(" ").isEmpty());
        assertTrue(response.findInteractionBySourceCode("").isEmpty());
        assertTrue(response.findInteractionBySourceCode("unknown").isEmpty());
        assertEquals(interactionsBeforeLookup, response.interactions());
    }

    @Test
    void preservesSuppliedListIdentityAndMutability() {
        WorkstreamInteraction first = oldInteraction("interaction-1");
        WorkstreamInteraction second = oldInteraction("interaction-2");
        List<WorkstreamInteraction> supplied = new ArrayList<>(List.of(first));
        WorkstreamInteractionsResponse response = new WorkstreamInteractionsResponse(supplied, 1, 1, 1000, false);

        assertSame(supplied, response.interactions());

        supplied.add(second);
        assertEquals(List.of(first, second), response.interactions());

        response.interactions().clear();
        assertTrue(supplied.isEmpty());
    }

    @Test
    void normalizesOnlyNullInteractionListsToEmptyLists() {
        WorkstreamInteractionsResponse nullInteractions = new WorkstreamInteractionsResponse(null, 0, 1, 1000, false);

        assertEquals(List.of(), nullInteractions.interactions());
        assertTrue(nullInteractions.findInteractionBySourceCode("review").isEmpty());
        assertTrue(new WorkstreamInteractionsResponse(List.of(), 0, 1, 1000, false)
            .findInteractionBySourceCode("review")
            .isEmpty());
    }

    @Test
    void lookupSkipsNullInteractionEntries() {
        WorkstreamInteraction matching = interactionWithSourceCode("interaction-1", "REVIEW");
        List<WorkstreamInteraction> supplied = new ArrayList<>();
        supplied.add(null);
        supplied.add(matching);
        WorkstreamInteractionsResponse response = new WorkstreamInteractionsResponse(supplied, 2, 1, 1000, false);

        assertSame(matching, response.findInteractionBySourceCode(" review ").orElseThrow());
        assertSame(supplied, response.interactions());
    }

    @Test
    void preservesThePreV150InteractionConstructorWithNullSourceCode() {
        WorkstreamInteraction interaction = oldInteraction("interaction-1");

        assertNull(interaction.sourceCode());
    }

    private static WorkstreamInteraction oldInteraction(String id) {
        return new WorkstreamInteraction(
            id, "workstream-1", "Support", "Review", null, "active",
            "source-participant", "target-participant", List.of(), null, null, List.of(),
            null, null, null, List.of(), null, null, null
        );
    }

    private static WorkstreamInteraction interactionWithSourceCode(String id, String sourceCode) {
        return new WorkstreamInteraction(
            id, "workstream-1", "Support", "Review", null, "active", sourceCode,
            "source-participant", "target-participant", List.of(), null, null, List.of(),
            null, null, null, List.of(), null, null, null
        );
    }
}
