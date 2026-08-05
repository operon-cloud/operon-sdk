package cloud.operon.sdk.signing;

import com.fasterxml.jackson.databind.JsonNode;
import cloud.operon.sdk.OperonApiException;
import cloud.operon.sdk.OperonException;
import cloud.operon.sdk.internal.ApiErrorDecoder;
import cloud.operon.sdk.internal.HttpUtil;
import cloud.operon.sdk.internal.Json;

import java.io.IOException;
import java.net.http.HttpClient;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Signer implementation that delegates to the Operon DID service.
 */
public final class SelfSigner implements Signer {

    private final HttpClient httpClient;
    private final String baseUrl;
    private final Duration timeout;

    public SelfSigner(HttpClient httpClient, String baseUrl, Duration timeout) {
        this.httpClient = Objects.requireNonNull(httpClient, "httpClient");
        this.baseUrl = Objects.requireNonNull(baseUrl, "baseUrl");
        this.timeout = Objects.requireNonNull(timeout, "timeout");
    }

    @Override
    public SigningResult sign(String bearerToken, String payloadHash, String algorithm) throws OperonException {
        Map<String, String> requestBody = new HashMap<>();
        requestBody.put("payloadHash", payloadHash);
        requestBody.put("hashAlgorithm", "SHA-256");
        requestBody.put("algorithm", algorithm);

        HttpResponse<byte[]> response;
        try {
            response = HttpUtil.sendJson(
                httpClient,
                "POST",
                baseUrl + "/v1/dids/self/sign",
                requestBody,
                bearerToken,
                timeout
            );
        } catch (IOException | InterruptedException ex) {
            if (ex instanceof InterruptedException) {
                Thread.currentThread().interrupt();
                throw new OperonException("self sign request interrupted", ex);
            }
            throw new OperonException("self sign request: " + ex.getMessage(), ex);
        }

        try {
            if (response.statusCode() >= 400) {
                throw ApiErrorDecoder.decode(response.statusCode(), response.body());
            }

            JsonNode node = Json.mapper().readTree(response.body());
            JsonNode signature = node.path("signature");
            String algorithmValue = signature.path("algorithm").asText();
            String value = signature.path("value").asText();
            String keyId = signature.path("keyId").asText();

            if (algorithmValue == null || algorithmValue.isBlank() || value == null || value.isBlank()) {
                throw new OperonException("sign response missing signature");
            }
            return new SigningResult(algorithmValue, value, keyId == null || keyId.isBlank() ? null : keyId);
        } catch (IOException ex) {
            throw new OperonException("decode sign response: " + ex.getMessage(), ex);
        }
    }
}
