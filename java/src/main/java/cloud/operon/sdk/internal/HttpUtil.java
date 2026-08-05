package cloud.operon.sdk.internal;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpTimeoutException;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * Helper methods for issuing HTTP requests with JSON payloads.
 */
public final class HttpUtil {

    private HttpUtil() {
    }

    public static HttpResponse<byte[]> sendJson(
        HttpClient client,
        String method,
        String url,
        Object payload,
        String bearerToken,
        Duration timeout
    )
        throws IOException, InterruptedException {

        HttpRequest.Builder builder = HttpRequest.newBuilder()
            .uri(URI.create(url))
            .timeout(timeout);

        if (payload == null) {
            builder.method(method, HttpRequest.BodyPublishers.noBody());
        } else {
            byte[] body = Json.mapper().writeValueAsBytes(payload);
            builder.method(method, HttpRequest.BodyPublishers.ofByteArray(body));
            builder.header("Content-Type", "application/json");
        }

        if (bearerToken != null && !bearerToken.isBlank()) {
            builder.header("Authorization", "Bearer " + bearerToken);
        }

        builder.header("Accept", "application/json");

        HttpRequest request = builder.build();
        return send(client, request, timeout);
    }

    public static HttpResponse<byte[]> send(HttpClient client, HttpRequest request, Duration timeout)
        throws IOException, InterruptedException {
        CompletableFuture<HttpResponse<byte[]>> pending = client.sendAsync(
            request,
            HttpResponse.BodyHandlers.ofByteArray()
        );
        try {
            return pending.get(Math.max(timeout.toMillis(), 1L), TimeUnit.MILLISECONDS);
        } catch (InterruptedException ex) {
            pending.cancel(true);
            throw ex;
        } catch (TimeoutException ex) {
            pending.cancel(true);
            HttpTimeoutException timeoutException = new HttpTimeoutException(
                "request timed out after " + timeout
            );
            timeoutException.initCause(ex);
            throw timeoutException;
        } catch (ExecutionException ex) {
            Throwable cause = ex.getCause();
            if (cause instanceof IOException ioException) {
                throw ioException;
            }
            throw new IOException("request failed: " + cause.getMessage(), cause);
        }
    }
}
