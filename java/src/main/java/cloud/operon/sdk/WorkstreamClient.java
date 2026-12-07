package cloud.operon.sdk;

import cloud.operon.sdk.Observations.ObservationCaseDetail;
import cloud.operon.sdk.Observations.ObservationCaseSummary;
import cloud.operon.sdk.Observations.ObservationReceipt;
import cloud.operon.sdk.Observations.ObservationResource;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonUnwrapped;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;

/** Reports and reads case activity in the Workstream scoped to the credential. */
public final class WorkstreamClient {
    private final OperonClient client;
    private final String workstreamOverride;

    WorkstreamClient(OperonClient client, String workstreamOverride) {
        this.client = client;
        this.workstreamOverride = workstreamOverride;
    }

    /** Reports one opening Movement with optional name:value Case tags. */
    public ObservationReceipt createCase(Movement opening, String... tags) throws OperonException {
        return reportMovement(opening, tags);
    }

    /** Reports a Movement with optional name:value Case tags. */
    public ObservationReceipt reportMovement(Movement movement, String... tags) throws OperonException {
        return postMovement(withTags(movement, tags));
    }

    /** Reports a queue or assignee change with optional name:value Case tags. */
    public ObservationReceipt reportAssignment(Assignment assignment, String... tags) throws OperonException {
        return postAssignment(withTags(assignment, tags));
    }

    /** Reports a Decision with optional name:value Case tags. */
    public ObservationReceipt reportDecision(Decision decision, String... tags) throws OperonException {
        return postDecision(withTags(decision, tags));
    }

    ObservationReceipt postMovement(Object body) throws OperonException {
        return request("POST", "movements", body, ObservationReceipt.class);
    }

    ObservationReceipt postAssignment(Object body) throws OperonException {
        return request("POST", "assignments", body, ObservationReceipt.class);
    }

    ObservationReceipt postDecision(Object body) throws OperonException {
        return request("POST", "decisions", body, ObservationReceipt.class);
    }

    /** Retrieves a receipt while its status record is available. */
    public ObservationReceipt getReceipt(String receiptId) throws OperonException {
        return request("GET", "receipts/" + encodePathSegment(receiptId), null, ObservationReceipt.class);
    }

    /** Returns capture settings and catalogs for this Workstream. */
    public WorkstreamConfiguration getConfiguration() throws OperonException {
        return request("GET", "configuration", null, WorkstreamConfiguration.class);
    }

    /** Returns the saved Resources in this Workstream. */
    public List<ObservationResource> listResources() throws OperonException {
        return request("GET", "resources", null, Observations.ResourcesResponse.class).resources();
    }

    /** Returns up to ten Cases ordered by most recent activity. */
    public List<ObservationCaseSummary> listCases() throws OperonException {
        return request("GET", "cases", null, Observations.CasesResponse.class).cases();
    }

    /** Looks up a Case by its platform ID. A missing Case returns an HTTP 404 exception. */
    public ObservationCaseSummary getCase(String caseId) throws OperonException {
        return request("GET", casePath(caseId), null, ObservationCaseSummary.class);
    }

    /** Looks up a Case by its exact source correlation ID. A missing Case returns an HTTP 404 exception. */
    public ObservationCaseSummary lookupCaseByCorrelationId(String correlationId) throws OperonException {
        return request("POST", "cases/lookup", new CaseLookup(correlationId), ObservationCaseSummary.class);
    }

    /** Returns Case detail and the complete chronological event history by platform Case ID. */
    public ObservationCaseDetail getCaseHistory(String caseId) throws OperonException {
        return request("GET", casePath(caseId) + "/history", null, Observations.HistoryResponse.class).detail();
    }

    private <T> T request(String method, String resource, Object body, Class<T> resultType) throws OperonException {
        return client.workflowRequest(method, resource, body, resultType, workstreamOverride);
    }

    private static String casePath(String caseId) throws OperonException {
        if (caseId == null || caseId.isBlank() || caseId.equals(".") || caseId.equals("..")) {
            throw new OperonException("invalid platform Case ID");
        }
        return "cases/" + encodePathSegment(caseId);
    }

    static String encodePathSegment(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8)
            .replace("+", "%20").replace("*", "%2A").replace("%7E", "~");
    }

    private static Object withTags(Object event, String[] tags) {
        return tags == null || tags.length == 0 ? event : new TaggedEvent(event, Arrays.asList(tags));
    }

    private record TaggedEvent(@JsonUnwrapped Object event, List<String> tags) {}

    private record CaseLookup(
        @JsonInclude(JsonInclude.Include.ALWAYS) String correlationId
    ) {}
}
