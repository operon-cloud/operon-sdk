package cloud.operon.sdk.internal;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import java.io.IOException;
import java.net.Authenticator;
import java.net.CookieHandler;
import java.net.ProxySelector;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class HttpUtilTest {

    @Test
    void cancelsPendingResponseWhenWaitIsInterrupted() throws Exception {
        PendingHttpClient client = new PendingHttpClient();
        HttpRequest request = HttpRequest.newBuilder()
            .uri(URI.create("https://example.invalid/test"))
            .GET()
            .build();
        AtomicReference<Throwable> failure = new AtomicReference<>();
        Thread worker = new Thread(() -> {
            try {
                HttpUtil.send(client, request, Duration.ofSeconds(30));
            } catch (Throwable ex) {
                failure.set(ex);
            }
        }, "http-util-interruption-test");

        worker.start();
        assertTrue(client.started.await(2, TimeUnit.SECONDS), "request did not start");
        worker.interrupt();
        worker.join(TimeUnit.SECONDS.toMillis(2));

        assertFalse(worker.isAlive(), "interrupted request did not return");
        assertTrue(failure.get() instanceof InterruptedException);
        assertTrue(client.pending.get().isCancelled(), "pending response was not cancelled");
    }

    private static final class PendingHttpClient extends HttpClient {
        private final HttpClient defaults = HttpClient.newHttpClient();
        private final CountDownLatch started = new CountDownLatch(1);
        private final AtomicReference<CompletableFuture<?>> pending = new AtomicReference<>();

        @Override
        public Optional<CookieHandler> cookieHandler() {
            return defaults.cookieHandler();
        }

        @Override
        public Optional<Duration> connectTimeout() {
            return defaults.connectTimeout();
        }

        @Override
        public Redirect followRedirects() {
            return defaults.followRedirects();
        }

        @Override
        public Optional<ProxySelector> proxy() {
            return defaults.proxy();
        }

        @Override
        public SSLContext sslContext() {
            return defaults.sslContext();
        }

        @Override
        public SSLParameters sslParameters() {
            return defaults.sslParameters();
        }

        @Override
        public Optional<Authenticator> authenticator() {
            return defaults.authenticator();
        }

        @Override
        public Version version() {
            return defaults.version();
        }

        @Override
        public Optional<Executor> executor() {
            return defaults.executor();
        }

        @Override
        public <T> HttpResponse<T> send(HttpRequest request, HttpResponse.BodyHandler<T> responseBodyHandler)
            throws IOException, InterruptedException {
            throw new UnsupportedOperationException();
        }

        @Override
        public <T> CompletableFuture<HttpResponse<T>> sendAsync(
            HttpRequest request,
            HttpResponse.BodyHandler<T> responseBodyHandler
        ) {
            CompletableFuture<HttpResponse<T>> future = new CompletableFuture<>();
            pending.set(future);
            started.countDown();
            return future;
        }

        @Override
        public <T> CompletableFuture<HttpResponse<T>> sendAsync(
            HttpRequest request,
            HttpResponse.BodyHandler<T> responseBodyHandler,
            HttpResponse.PushPromiseHandler<T> pushPromiseHandler
        ) {
            return sendAsync(request, responseBodyHandler);
        }
    }
}
