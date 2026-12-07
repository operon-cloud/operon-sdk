package cloud.operon.sdk;

import com.fasterxml.jackson.databind.JsonNode;

/**
 * Exception representing an error returned by Operon services. When the backend responds with a non-2xx status
 * the SDK hydrates this type so callers can inspect the HTTP status, error code, details, and request ID.
 */
public final class OperonApiException extends OperonException {

    private static final long serialVersionUID = 1L;

    private final int statusCode;
    private final String code;
    private final transient JsonNode details;
    private final String requestId;

    public OperonApiException(int statusCode, String code, String message) {
        this(statusCode, code, message, null);
    }

    public OperonApiException(int statusCode, String code, String message, JsonNode details) {
        this(statusCode, code, message, details, null);
    }

    public OperonApiException(int statusCode, String code, String message, JsonNode details, String requestId) {
        super(message == null || message.isBlank() ? defaultMessage(statusCode, code) : message);
        this.statusCode = statusCode;
        this.code = code;
        this.details = details;
        this.requestId = requestId;
    }

    /**
     * @return HTTP status code returned by the Operon API.
     */
    public int getStatusCode() {
        return statusCode;
    }

    /**
     * @return Operon-specific error code (nullable when the response body did not include one).
     */
    public String getCode() {
        return code;
    }

    /**
     * @return structured server error details, or null when the response did not include them.
     */
    public JsonNode getDetails() {
        return details;
    }

    /** @return server request ID, or null when the response did not include one. */
    public String getRequestId() {
        return requestId;
    }

    private static String defaultMessage(int status, String code) {
        if (code == null || code.isBlank()) {
            return "Operon request failed with status " + status;
        }
        return "Operon request failed with status " + status + " (" + code + ")";
    }
}
