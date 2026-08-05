package cloud.operon.sdk;

import com.fasterxml.jackson.databind.JsonNode;

/**
 * Exception representing an error returned by Operon services. When the backend responds with a non-2xx status
 * the SDK hydrates this type so callers can inspect the HTTP status, error code, and structured details.
 */
public final class OperonApiException extends OperonException {

    private static final long serialVersionUID = 1L;

    private final int statusCode;
    private final String code;
    private final transient JsonNode details;

    public OperonApiException(int statusCode, String code, String message) {
        this(statusCode, code, message, null);
    }

    public OperonApiException(int statusCode, String code, String message, JsonNode details) {
        super(message == null || message.isBlank() ? defaultMessage(statusCode, code) : message);
        this.statusCode = statusCode;
        this.code = code;
        this.details = details;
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

    private static String defaultMessage(int status, String code) {
        if (code == null || code.isBlank()) {
            return "Operon request failed with status " + status;
        }
        return "Operon request failed with status " + status + " (" + code + ")";
    }
}
