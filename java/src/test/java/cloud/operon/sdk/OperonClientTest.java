package cloud.operon.sdk;

import com.fasterxml.jackson.databind.JsonNode;
import cloud.operon.sdk.auth.Token;
import cloud.operon.sdk.auth.TokenProvider;
import cloud.operon.sdk.internal.Json;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpTimeoutException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class OperonClientTest {

    private HttpServer server;
    private URI baseUri;
    private volatile String lastTransactionBody;
    private volatile String lastInteractionsAuthorization;
    private volatile String lastSigningAuthorization;
    private volatile String lastTransactionAuthorization;
    private final AtomicInteger tokenCalls = new AtomicInteger();
    private final AtomicInteger signingRequests = new AtomicInteger();
    private final AtomicInteger transactionRequests = new AtomicInteger();
    private final AtomicInteger catalogRequests = new AtomicInteger();
    private CountDownLatch heartbeatSeen;

    private final DelegatingHandler tokenHandler = new DelegatingHandler();
    private final DelegatingHandler interactionsHandler = new DelegatingHandler();
    private final DelegatingHandler participantsHandler = new DelegatingHandler();
    private final DelegatingHandler transactionsHandler = new DelegatingHandler();
    private final DelegatingHandler signerHandler = new DelegatingHandler();
    private final DelegatingHandler verifyHandler = new DelegatingHandler();
    private final DelegatingHandler workstreamHandler = new DelegatingHandler();
    private final DelegatingHandler workstreamInteractionsHandler = new DelegatingHandler();
    private final DelegatingHandler workstreamParticipantsHandler = new DelegatingHandler();
    private final DelegatingHandler heartbeatHandler = new DelegatingHandler();

    @BeforeEach
    void setUp() throws IOException {
        server = HttpServer.create(new InetSocketAddress(0), 0);
        tokenHandler.delegate = new TokenHandler();
        interactionsHandler.delegate = new InteractionsHandler();
        participantsHandler.delegate = new ParticipantsHandler();
        transactionsHandler.delegate = new TransactionHandler();
        signerHandler.delegate = new SigningHandler();
        verifyHandler.delegate = new VerifyHandler();
        workstreamHandler.delegate = new WorkstreamHandler();
        workstreamInteractionsHandler.delegate = new WorkstreamInteractionsHandler();
        workstreamParticipantsHandler.delegate = new WorkstreamParticipantsHandler();
        heartbeatHandler.delegate = new HeartbeatHandler();

        server.createContext("/oauth2/token", tokenHandler);
        server.createContext("/client-api/v1/interactions", interactionsHandler);
        server.createContext("/client-api/v1/participants", participantsHandler);
        server.createContext("/client-api/v1/transactions", transactionsHandler);
        server.createContext("/client-api/v1/dids/self/sign", signerHandler);
        server.createContext("/client-api/v1/dids/did:test:source/signature/verify", verifyHandler);
        server.createContext("/client-api/v1/workstreams/wstr-1", workstreamHandler);
        server.createContext("/client-api/v1/workstreams/wstr-1/interactions", workstreamInteractionsHandler);
        server.createContext("/client-api/v1/workstreams/wstr-1/participants", workstreamParticipantsHandler);
        server.createContext("/client-api/v1/session/heartbeat", heartbeatHandler);
        server.createContext("/client-api/v2/session/heartbeat", heartbeatHandler);
        server.start();

        baseUri = URI.create("http://localhost:" + server.getAddress().getPort());
        lastTransactionBody = null;
        lastInteractionsAuthorization = null;
        lastSigningAuthorization = null;
        lastTransactionAuthorization = null;
        tokenCalls.set(0);
        signingRequests.set(0);
        transactionRequests.set(0);
        catalogRequests.set(0);
        heartbeatSeen = new CountDownLatch(1);
    }

    @AfterEach
    void tearDown() {
        if (server != null) {
            server.stop(0);
        }
    }

    @Test
    void submitTransactionResolvesInteractionMetadataAndSerializesParityFields() throws Exception {
        Config config = Config.builder()
            .baseUrl(baseUri + "/client-api")
            .tokenUrl(baseUri + "/oauth2/token")
            .clientId("client-id")
            .clientSecret("client-secret")
            .httpClient(HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build())
            .disableSelfSign(true)
            .build();

        OperonClient client = new OperonClient(config);
        client.init();

        TransactionRequest request = TransactionRequest.builder()
            .correlationId("corr-123")
            .interactionId("intr-1")
            .signature(new Signature("EdDSA", "base64sig", null))
            .label("Test submission")
            .tags(List.of(" priority: high ", ""))
            .payload("example payload")
            .state("open")
            .stateId("state-1")
            .stateLabel("Open")
            .roiBaseCost(7)
            .roiBaseTime(5)
            .roiCostSaving(3)
            .roiTimeSaving(2)
            .activeTimeSeconds(42)
            .actorExternalId("agent-1")
            .actorExternalDisplayName("Agent One")
            .actorExternalSource("crm")
            .assigneeExternalId("owner-2")
            .assigneeExternalDisplayName("Owner Two")
            .assigneeExternalSource("crm")
            .customerId("cust-1")
            .workspaceId("wksp-1")
            .createdBy("user-1")
            .build();

        Transaction txn = client.submitTransaction(request);
        assertNotNull(txn);
        assertEquals("txn-1", txn.id());
        assertEquals("did:test:source", txn.sourceDid());
        assertEquals("did:test:target", txn.targetDid());

        assertNotNull(lastTransactionBody, "transaction payload not captured");
        JsonNode submission = Json.mapper().readTree(lastTransactionBody);
        assertEquals("corr-123", submission.path("correlationId").asText());
        assertEquals("wstr-1", submission.path("workstreamId").asText());
        assertEquals("intr-1", submission.path("interactionId").asText());
        assertTrue(!submission.has("interactionSourceCode"));
        assertEquals("did:test:source", submission.path("sourceDid").asText());
        assertEquals("did:test:target", submission.path("targetDid").asText());
        assertEquals("base64sig", submission.path("signature").path("value").asText());
        assertEquals("EdDSA", submission.path("signature").path("algorithm").asText());
        assertEquals("Test submission", submission.path("label").asText());
        assertEquals("priority: high", submission.path("tags").get(0).asText());
        assertEquals(7, submission.path("roiBaseCost").asInt());
        assertEquals(42, submission.path("activeTimeSeconds").asInt());
        assertEquals("agent-1", submission.path("actorExternalId").asText());
        assertEquals("owner-2", submission.path("assigneeExternalId").asText());

        client.close();
    }

    @Test
    void usesOneOperationTokenForManagedSignAndSubmitAfterEnrichment() throws Exception {
        signerHandler.delegate = exchange -> {
            signingRequests.incrementAndGet();
            lastSigningAuthorization = exchange.getRequestHeaders().getFirst("Authorization");
            respond(exchange, 200, "{\"signature\":{\"algorithm\":\"ES256\",\"value\":\"signed-value\"}}");
        };
        RotatingProvider provider = new RotatingProvider(
            token("init-token", "did:init:participant", "wstr-1"),
            token("catalog-token", "did:catalog:participant", "wstr-1"),
            token("operation-token", "did:operation:participant", "wstr-1")
        );
        Config config = providerConfig(provider)
            .disableSelfSign(false)
            .build();

        try (OperonClient client = new OperonClient(config)) {
            Transaction transaction = client.submitTransaction(TransactionRequest.builder()
                .correlationId("corr-operation-token")
                .interactionId("intr-1")
                .payload("operation payload")
                .build());

            assertNotNull(transaction);
            assertEquals(3, provider.calls());
            assertEquals("Bearer catalog-token", lastInteractionsAuthorization);
            assertEquals("Bearer operation-token", lastSigningAuthorization);
            assertEquals(lastSigningAuthorization, lastTransactionAuthorization);
            JsonNode submission = Json.mapper().readTree(lastTransactionBody);
            assertEquals("did:test:source#keys-1", submission.path("signature").path("keyId").asText());
        }
    }

    @Test
    void rejectsMissingDidOnCurrentOperationTokenBeforeSigning() throws Exception {
        RotatingProvider provider = new RotatingProvider(
            token("init-token", "did:init:participant", "wstr-1"),
            token("catalog-token", "did:catalog:participant", "wstr-1"),
            token("operation-token", null, "wstr-1")
        );
        Config config = providerConfig(provider)
            .disableSelfSign(false)
            .build();

        try (OperonClient client = new OperonClient(config)) {
            client.interactions();

            OperonException error = assertThrows(OperonException.class, () -> client.submitTransaction(
                TransactionRequest.builder()
                    .correlationId("corr-missing-did")
                    .interactionId("intr-1")
                    .payload("payload")
                    .build()
            ));

            assertEquals("participant DID unavailable on access token", error.getMessage());
            assertEquals(0, signingRequests.get());
            assertEquals(0, transactionRequests.get());
        }
    }

    @Test
    void generateSignatureHeadersRejectsMissingCurrentTokenDidBeforeSigning() throws Exception {
        RotatingProvider provider = new RotatingProvider(
            token("init-token", "did:init:participant", "wstr-1"),
            token("operation-token", null, "wstr-1")
        );
        Config config = providerConfig(provider)
            .disableSelfSign(false)
            .build();

        try (OperonClient client = new OperonClient(config)) {
            client.init();

            OperonException error = assertThrows(
                OperonException.class,
                () -> client.generateSignatureHeaders("payload".getBytes(StandardCharsets.UTF_8), "EdDSA")
            );

            assertEquals("participant DID unavailable on access token", error.getMessage());
            assertEquals(0, signingRequests.get());
        }
    }

    @Test
    void manualSignatureUsesHashOnlyPayloadAndOmitsAbsentFields() throws Exception {
        Config config = Config.builder()
            .baseUrl(baseUri + "/client-api")
            .tokenUrl(baseUri + "/oauth2/token")
            .clientId("client-id")
            .clientSecret("client-secret")
            .httpClient(HttpClient.newHttpClient())
            .disableSelfSign(false)
            .build();

        try (OperonClient client = new OperonClient(config)) {
            client.submitTransaction(TransactionRequest.builder()
                .correlationId("corr-manual")
                .interactionId("intr-1")
                .signature(new Signature("EdDSA", "manual-signature", "did:test:source#keys-1"))
                .payload("deterministic payload")
                .activeTimeSeconds(0)
                .state("open")
                .stateId("state-1")
                .stateLabel("Open")
                .build());
        }

        JsonNode submission = Json.mapper().readTree(lastTransactionBody);
        String expectedHash = Base64.getUrlEncoder().withoutPadding().encodeToString(
            MessageDigest.getInstance("SHA-256").digest("deterministic payload".getBytes(StandardCharsets.UTF_8))
        );
        assertEquals(expectedHash, submission.path("payloadHash").asText());
        assertTrue(!submission.has("payloadData"));
        assertTrue(!submission.has("sourceCode"));
        assertTrue(!submission.has("interactionSourceCode"));
        assertTrue(!submission.has("sourceResourceType"));
        assertTrue(!submission.has("sourceResourceId"));
        assertEquals(0, submission.path("activeTimeSeconds").asInt());
        assertEquals("open", submission.path("state").asText());
        assertEquals("state-1", submission.path("stateId").asText());
        assertEquals("Open", submission.path("stateLabel").asText());
        assertTrue(!submission.has("label"));
        assertTrue(!submission.has("tags"));
        assertTrue(!submission.has("roiCost"));
        assertEquals(0, signingRequests.get());
    }

    @Test
    void omitsBlankAndZeroOptionalTransactionFields() throws Exception {
        Config config = Config.builder()
            .baseUrl(baseUri + "/client-api")
            .tokenUrl(baseUri + "/oauth2/token")
            .clientId("client-id")
            .clientSecret("client-secret")
            .httpClient(HttpClient.newHttpClient())
            .disableSelfSign(true)
            .build();

        try (OperonClient client = new OperonClient(config)) {
            client.submitTransaction(TransactionRequest.builder()
                .correlationId("corr-omission")
                .interactionId("intr-1")
                .signature(new Signature("EdDSA", "manual-signature", " "))
                .payload("payload")
                .activeTimeSeconds(0)
                .roiClassification(" ")
                .roiCost(0)
                .roiTime(0)
                .roiBaseCost(0)
                .roiBaseTime(0)
                .roiCostSaving(0)
                .roiTimeSaving(0)
                .state(" ")
                .stateId(" ")
                .stateLabel(" ")
                .label(" ")
                .tags(List.of(" ", ""))
                .actorExternalId(" ")
                .actorExternalDisplayName(" ")
                .actorExternalSource(" ")
                .assigneeExternalId(" ")
                .assigneeExternalDisplayName(" ")
                .assigneeExternalSource(" ")
                .customerId(" ")
                .workspaceId(" ")
                .createdBy(" ")
                .build());
        }

        assertTransactionOmissions(Json.mapper().readTree(lastTransactionBody));
    }

    @Test
    void preservesStructuredTransactionApiErrors() throws Exception {
        transactionsHandler.delegate = exchange -> respond(
            exchange,
            422,
            """
                {
                  "code":"invalid_transaction",
                  "message":"transaction rejected",
                  "detail":{"source":"singular"},
                  "details":{"field":"stateId","reason":"bad state"}
                }
                """
        );
        Config config = Config.builder()
            .baseUrl(baseUri + "/client-api")
            .tokenUrl(baseUri + "/oauth2/token")
            .clientId("client-id")
            .clientSecret("client-secret")
            .httpClient(HttpClient.newHttpClient())
            .disableSelfSign(true)
            .build();

        try (OperonClient client = new OperonClient(config)) {
            OperonApiException error = assertThrows(OperonApiException.class, () -> client.submitTransaction(
                TransactionRequest.builder()
                    .correlationId("corr-error")
                    .interactionId("intr-1")
                    .signature(new Signature("EdDSA", "manual", "did:test:source#keys-1"))
                    .payload("payload")
                    .build()
            ));

            assertEquals(422, error.getStatusCode());
            assertEquals("invalid_transaction", error.getCode());
            assertEquals("transaction rejected", error.getMessage());
            assertEquals("stateId", error.getDetails().path("field").asText());
            assertEquals("bad state", error.getDetails().path("reason").asText());
        }
    }

    @Test
    void heartbeat401UsesDefaultProviderRefreshFallback() throws Exception {
        AtomicInteger providerCalls = new AtomicInteger();
        TokenProvider provider = () -> {
            providerCalls.incrementAndGet();
            return token("heartbeat-token", null, null);
        };
        Config config = providerConfig(provider)
            .disableSelfSign(true)
            .sessionHeartbeatInterval(Duration.ofMinutes(1))
            .sessionHeartbeatTimeout(Duration.ofSeconds(2))
            .build();

        try (OperonClient client = new OperonClient(config)) {
            client.init();
            assertTrue(heartbeatSeen.await(2, TimeUnit.SECONDS), "heartbeat did not run immediately");

            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2);
            while (providerCalls.get() < 3 && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            assertEquals(3, providerCalls.get());
        }
    }

    @Test
    void reloadsReferenceDataWhenTokenWorkstreamScopeChanges() throws Exception {
        installTokenScopedCatalog();
        RotatingProvider provider = new RotatingProvider(
            token("scope-one", "did:test:source", "wstr-1"),
            token("scope-one", "did:test:source", "wstr-1"),
            token("scope-two", "did:test:source", "wstr-2")
        );
        Config config = providerConfig(provider)
            .disableSelfSign(true)
            .build();

        try (OperonClient client = new OperonClient(config)) {
            assertEquals("intr-scope-one", client.interactions().get(0).id());

            client.getWorkstream("wstr-1");

            assertEquals("intr-scope-two", client.interactions().get(0).id());
            assertEquals(2, catalogRequests.get());
        }
    }

    @Test
    void reloadsOpaqueReferenceDataAfterAnotherTokenAcquisition() throws Exception {
        installTokenScopedCatalog();
        RotatingProvider provider = new RotatingProvider(
            token("opaque-one", "did:test:source", null),
            token("opaque-one", "did:test:source", null),
            token("opaque-two", "did:test:source", null)
        );
        Config config = providerConfig(provider)
            .disableSelfSign(true)
            .build();

        try (OperonClient client = new OperonClient(config)) {
            assertEquals("intr-opaque-one", client.interactions().get(0).id());

            client.getWorkstream("wstr-1");

            assertEquals("intr-opaque-two", client.interactions().get(0).id());
            assertEquals(2, catalogRequests.get());
        }
    }

    @Test
    void heartbeatScopeRefreshInvalidatesReferenceData() throws Exception {
        installTokenScopedCatalog();
        CountDownLatch firstHeartbeat = new CountDownLatch(1);
        CountDownLatch refreshRequested = new CountDownLatch(1);
        AtomicInteger heartbeatRequests = new AtomicInteger();
        heartbeatHandler.delegate = exchange -> {
            if (heartbeatRequests.incrementAndGet() == 1) {
                firstHeartbeat.countDown();
                respond(exchange, 200, "{}");
            } else {
                respond(exchange, 401, "{}");
            }
        };
        AtomicReference<Token> current = new AtomicReference<>(
            token("heartbeat-one", "did:test:source", "wstr-1")
        );
        TokenProvider provider = new TokenProvider() {
            @Override
            public Token token() {
                return current.get();
            }

            @Override
            public Token forceRefresh() {
                Token refreshed = OperonClientTest.token("heartbeat-two", "did:test:source", "wstr-2");
                current.set(refreshed);
                refreshRequested.countDown();
                return refreshed;
            }
        };
        Config config = providerConfig(provider)
            .disableSelfSign(true)
            .sessionHeartbeatInterval(Duration.ofMillis(200))
            .sessionHeartbeatTimeout(Duration.ofSeconds(1))
            .sessionHeartbeatUrl(baseUri + "/client-api/v1/session/heartbeat")
            .build();

        try (OperonClient client = new OperonClient(config)) {
            client.init();
            assertTrue(firstHeartbeat.await(2, TimeUnit.SECONDS), "initial heartbeat did not complete");
            assertEquals("intr-heartbeat-one", client.interactions().get(0).id());
            assertTrue(refreshRequested.await(2, TimeUnit.SECONDS), "heartbeat refresh was not requested");

            String interactionId = null;
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2);
            while (System.nanoTime() < deadline) {
                interactionId = client.interactions().get(0).id();
                if ("intr-heartbeat-two".equals(interactionId)) {
                    break;
                }
                Thread.sleep(10);
            }
            assertEquals("intr-heartbeat-two", interactionId);
            assertEquals(2, catalogRequests.get());
        }
    }

    @Test
    void appliesConfiguredTimeoutToCompletedConnections() throws Exception {
        workstreamHandler.delegate = exchange -> {
            try {
                Thread.sleep(250);
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
            }
            respond(exchange, 200, workstreamResponse());
        };
        Config config = providerConfig(tokenProvider(token("timeout-token", "did:test:source", "wstr-1")))
            .disableSelfSign(true)
            .httpTimeout(Duration.ofMillis(50))
            .build();

        try (OperonClient client = new OperonClient(config)) {
            OperonException error = assertThrows(OperonException.class, client::getWorkstream);

            assertTrue(error.getCause() instanceof HttpTimeoutException);
        }
    }

    @Test
    void appliesConfiguredTimeoutThroughResponseBodyCompletion() throws Exception {
        workstreamHandler.delegate = exchange -> {
            byte[] body = workstreamResponse().getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream output = exchange.getResponseBody()) {
                output.write(body, 0, 8);
                output.flush();
                try {
                    Thread.sleep(250);
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                }
                output.write(body, 8, body.length - 8);
            }
        };
        Config config = providerConfig(tokenProvider(token("timeout-token", "did:test:source", "wstr-1")))
            .disableSelfSign(true)
            .httpTimeout(Duration.ofMillis(50))
            .build();

        try (OperonClient client = new OperonClient(config)) {
            OperonException error = assertThrows(OperonException.class, client::getWorkstream);

            assertTrue(error.getCause() instanceof HttpTimeoutException);
        }
    }

    @Test
    void workstreamEndpointsUseTokenScopedWorkstream() throws Exception {
        Config config = Config.builder()
            .baseUrl(baseUri + "/client-api")
            .tokenUrl(baseUri + "/oauth2/token")
            .clientId("client-id")
            .clientSecret("client-secret")
            .httpClient(HttpClient.newHttpClient())
            .disableSelfSign(true)
            .build();

        OperonClient client = new OperonClient(config);
        client.init();

        Workstream workstream = client.getWorkstream();
        assertEquals("wstr-1", workstream.id());
        assertEquals("state-2", workstream.defaultStateId());
        assertEquals(3, workstream.states().size());
        assertEquals("new", workstream.states().get(0).sourceCode());
        assertTrue(workstream.states().get(0).slaClockStart());
        assertTrue(!workstream.states().get(0).slaClockStop());

        WorkstreamInteractionsResponse interactions = client.getWorkstreamInteractions();
        assertEquals(1, interactions.interactions().size());
        assertEquals("CLIENT-REVIEW", interactions.interactions().get(0).sourceCode());
        assertEquals("wint-1", interactions.findInteractionBySourceCode(" client-review ").orElseThrow().id());

        WorkstreamParticipantsResponse participants = client.getWorkstreamParticipants();
        assertEquals(1, participants.participants().size());

        client.close();
    }

    @Test
    void generateAndValidateSignatureHeaders() throws Exception {
        Config config = Config.builder()
            .baseUrl(baseUri + "/client-api")
            .tokenUrl(baseUri + "/oauth2/token")
            .clientId("client-id")
            .clientSecret("client-secret")
            .httpClient(HttpClient.newHttpClient())
            .disableSelfSign(false)
            .signingAlgorithm("ES256")
            .build();

        OperonClient client = new OperonClient(config);
        client.init();

        byte[] payload = "{\"demo\":true}".getBytes(StandardCharsets.UTF_8);
        Map<String, String> headers = client.generateSignatureHeaders(payload, "");

        assertEquals("did:test:source", headers.get(OperonClient.HEADER_OPERON_DID));
        assertEquals("ES256", headers.get(OperonClient.HEADER_OPERON_SIGNATURE_ALGO));

        SignatureValidationResult result = client.validateSignatureHeaders(payload, headers);
        assertEquals("VALID", result.status());

        client.close();
    }

    @Test
    void throwsWhenInteractionMissingAfterReload() throws Exception {
        interactionsHandler.delegate = exchange -> respond(exchange, 200, "{\"data\":[]}");

        Config config = Config.builder()
            .baseUrl(baseUri + "/client-api")
            .tokenUrl(baseUri + "/oauth2/token")
            .clientId("client-id")
            .clientSecret("client-secret")
            .httpClient(HttpClient.newHttpClient())
            .disableSelfSign(true)
            .build();

        OperonClient client = new OperonClient(config);
        client.init();

        TransactionRequest request = TransactionRequest.builder()
            .correlationId("missing")
            .interactionId("intr-unknown")
            .signature(new Signature("EdDSA", "sig", null))
            .payload("payload")
            .build();

        OperonException ex = assertThrows(OperonException.class, () -> client.submitTransaction(request));
        assertTrue(ex.getMessage().contains("interaction intr-unknown not found"));
    }

    private class TokenHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            tokenCalls.incrementAndGet();
            String token = buildToken();
            String body = "{\"access_token\":\"" + token + "\",\"expires_in\":3600}";
            respond(exchange, 200, body);
        }
    }

    private class InteractionsHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            lastInteractionsAuthorization = exchange.getRequestHeaders().getFirst("Authorization");
            String body = "{\"data\":[{\"id\":\"intr-1\",\"workstreamId\":\"wstr-1\",\"sourceParticipantId\":\"part-1\",\"targetParticipantId\":\"part-2\"}],\"totalCount\":1}";
            respond(exchange, 200, body);
        }
    }

    private static class ParticipantsHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            String body = "{\"data\":[{\"id\":\"part-1\",\"did\":\"did:test:source\"},{\"id\":\"part-2\",\"did\":\"did:test:target\"}],\"totalCount\":2}";
            respond(exchange, 200, body);
        }
    }

    private class TransactionHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            transactionRequests.incrementAndGet();
            lastTransactionAuthorization = exchange.getRequestHeaders().getFirst("Authorization");
            byte[] body = exchange.getRequestBody().readAllBytes();
            lastTransactionBody = new String(body, StandardCharsets.UTF_8);
            String response = "{\"id\":\"txn-1\",\"correlationId\":\"corr-123\",\"workstreamId\":\"wstr-1\",\"interactionId\":\"intr-1\",\"timestamp\":\"2026-01-01T00:00:00Z\",\"sourceDid\":\"did:test:source\",\"targetDid\":\"did:test:target\",\"signature\":{\"algorithm\":\"EdDSA\",\"value\":\"sig\",\"keyId\":\"did:test:source#keys-1\"},\"payloadHash\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"status\":\"received\"}";
            respond(exchange, 200, response);
        }
    }

    private class SigningHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            signingRequests.incrementAndGet();
            lastSigningAuthorization = exchange.getRequestHeaders().getFirst("Authorization");
            String response = "{\"signature\":{\"algorithm\":\"ES256\",\"value\":\"signed-value\",\"keyId\":\"did:test:source#keys-1\"}}";
            respond(exchange, 200, response);
        }
    }

    private class HeartbeatHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            heartbeatSeen.countDown();
            respond(exchange, 401, "{}");
        }
    }

    private static class VerifyHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            String response = "{\"status\":\"VALID\",\"message\":\"ok\",\"did\":\"did:test:source\",\"payloadHash\":\"placeholder\",\"algorithm\":\"ES256\",\"keyId\":\"did:test:source#keys-1\"}";
            respond(exchange, 200, response);
        }
    }

    private static class WorkstreamHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            String response = workstreamResponse();
            respond(exchange, 200, response);
        }
    }

    private static class WorkstreamInteractionsHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            String response = "{\"interactions\":[{\"id\":\"wint-1\",\"workstreamId\":\"wstr-1\",\"sourceCode\":\"CLIENT-REVIEW\"}],\"totalCount\":1,\"page\":1,\"pageSize\":1000,\"hasMore\":false}";
            respond(exchange, 200, response);
        }
    }

    private static class WorkstreamParticipantsHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            String response = "{\"participants\":[{\"id\":\"wp-1\",\"did\":\"did:test:source\"}],\"totalCount\":1,\"page\":1,\"pageSize\":1000,\"hasMore\":false}";
            respond(exchange, 200, response);
        }
    }

    private static class DelegatingHandler implements HttpHandler {
        volatile HttpHandler delegate;

        @Override
        public void handle(HttpExchange exchange) throws IOException {
            if (delegate == null) {
                exchange.sendResponseHeaders(500, -1);
                exchange.close();
                return;
            }
            delegate.handle(exchange);
        }
    }

    private static void respond(HttpExchange exchange, int status, String body) throws IOException {
        exchange.getResponseHeaders().add("Content-Type", "application/json");
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(bytes);
        }
    }

    private static String buildToken() {
        String header = Base64.getUrlEncoder().withoutPadding().encodeToString("{\"alg\":\"none\"}".getBytes(StandardCharsets.UTF_8));
        String payloadJson = "{\"participant_did\":\"did:test:source\",\"workstream_id\":\"wstr-1\"}";
        String payload = Base64.getUrlEncoder().withoutPadding().encodeToString(payloadJson.getBytes(StandardCharsets.UTF_8));
        return header + '.' + payload + "._";
    }

    private static String workstreamResponse() {
        return """
            {
              "id":"wstr-1",
              "name":"Support",
              "status":"active",
              "defaultStateId":"state-2",
              "states":[
                {"id":"state-1","name":"Open","status":" active ","sourceCode":"new","slaClockStart":true,"slaClockStop":false},
                {"id":"state-2","name":"Review","status":"ACTIVE","sourceCode":"review","slaClockStart":false,"slaClockStop":true},
                {"id":"state-3","name":"Closed","status":"inactive","sourceCode":"done","slaClockStart":false,"slaClockStop":true}
              ]
            }
            """;
    }

    private static void assertTransactionOmissions(JsonNode submission) {
        assertEquals(0, submission.path("activeTimeSeconds").asInt());
        assertTrue(submission.path("signature").hasNonNull("value"));
        for (String field : List.of(
            "roiClassification",
            "roiCost",
            "roiTime",
            "roiBaseCost",
            "roiBaseTime",
            "roiCostSaving",
            "roiTimeSaving",
            "state",
            "stateId",
            "stateLabel",
            "label",
            "tags",
            "actorExternalId",
            "actorExternalDisplayName",
            "actorExternalSource",
            "assigneeExternalId",
            "assigneeExternalDisplayName",
            "assigneeExternalSource",
            "customerId",
            "workspaceId",
            "createdBy"
        )) {
            assertTrue(!submission.has(field), () -> field + " must be omitted");
        }
        assertEquals("did:test:source#keys-1", submission.path("signature").path("keyId").asText());
    }

    @Test
    void observationDecisionUsesSourceCodeAndScopedToken() throws Exception {
        AtomicReference<String> authorization = new AtomicReference<>();
        AtomicReference<String> body = new AtomicReference<>();
        server.createContext("/client-api/v2/workstreams/override/decisions", exchange -> {
            authorization.set(exchange.getRequestHeaders().getFirst("Authorization"));
            body.set(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            respond(exchange, 202, """
                {"receiptId":"r","sourceEventId":"e","caseCorrelationId":"c",
                 "acceptedAt":"2026-12-01T14:09:00Z","status":"accepted"}""");
        });
        Config config = providerConfig(() -> token("bearer", null, "ws")).build();
        try (OperonClient client = new OperonClient(config)) {
            var request = new Observations.DecisionRequest("e", "c", Instant.parse("2026-12-01T14:09:00Z"),
                0L, null, null, new Observations.ObservationSourceValue("APPROVED", null), null, null);
            assertEquals("r", client.submitDecision(request, "", "override").receiptId());
        }
        assertEquals("Bearer bearer", authorization.get());
        assertEquals(Json.mapper().readTree("""
            {"sourceEventId":"e","caseCorrelationId":"c","occurredAt":"2026-12-01T14:09:00Z",
             "sourceSequence":0,"decision":{"sourceCode":"APPROVED"}}"""), Json.mapper().readTree(body.get()));
    }

    @Test
    void flatObservationsUseScopedRoutesAndDecodeCaseHistory() throws Exception {
        String token = "eyJhbGciOiJub25lIn0." + Base64.getUrlEncoder().withoutPadding().encodeToString(
            "{\"workstream_id\":\"ws/1 a\",\"api_capabilities\":[\"observations\"]}".getBytes(StandardCharsets.UTF_8)
        ) + ".test";
        tokenHandler.delegate = exchange -> {
            tokenCalls.incrementAndGet();
            respond(exchange, 200, "{\"access_token\":\"" + token + "\",\"expires_in\":300}");
        };
        String stamp = "2026-12-04T17:05:09Z";
        Instant occurred = Instant.parse(stamp);
        String caseId = "case+part &é";
        String casePath = "cases/case%2Bpart%20%26%C3%A9";
        String start = "/gateway/client-api/v2/workstreams/ws%2F1%20a/";
        String summary = """
            {"id":"case+part &é","lastActivityAt":"2026-12-04T17:05:09Z",
             "queueResourceId":null,"systemId":"sys"}
            """;
        String receipt = """
            {"receiptId":"r/1","sourceEventId":"event","caseCorrelationId":"source",
             "acceptedAt":"2026-12-04T17:05:09Z","status":"accepted"}
            """;
        Map<String, String> responses = Map.of(
            "POST " + start + "movements", receipt,
            "POST " + start + "assignments", receipt,
            "POST " + start + "decisions", receipt,
            "GET " + start + "resources", "{\"resources\":[{\"resourceId\":\"q\",\"externalId\":\"queue\"}]}",
            "GET " + start + "configuration", """
                {"workstreamId":"ws/1 a","capabilities":{"movements":true},
                 "states":[{"id":"s1"},{"id":"s2"}],"movementReasons":[],"decisionTypes":[],"decisionReasons":[],
                 "systems":[{"id":"sys","stateIds":["s2","unknown","s1"]},{"id":"unmapped"}]}
                """,
            "GET " + start + "cases", "{\"cases\":[" + summary + ", {\"id\":\"other\",\"assigneeResourceId\":\"r\"}]}",
            "GET " + start + casePath, summary,
            "GET " + start + casePath + "/history", """
                {"case":{"caseId":"case+part &é","stateHistory":[
                  {"eventId":"movement","type":"movement","timestamp":"2026-12-04T17:05:09Z","activeTimeSeconds":0},
                  {"eventId":"decision","type":"decision","timestamp":"2026-12-04T17:06:00Z",
                   "decisionMetadata":{"decisionCode":"CUSTOM","childId":"line"}}]}}
                """
        );
        Map<String, String> requests = new ConcurrentHashMap<>();
        Map<String, String> authorizations = new ConcurrentHashMap<>();
        server.createContext("/gateway/client-api/v2/workstreams/", exchange -> {
            String key = exchange.getRequestMethod() + " " + exchange.getRequestURI().toASCIIString();
            requests.put(key, new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            authorizations.put(key, exchange.getRequestHeaders().getFirst("Authorization"));
            if (key.equals("GET " + start + "receipts/r%2F1")) {
                respond(exchange, 404, "{\"code\":\"NOT_FOUND\",\"message\":\"no longer available\",\"request_id\":\"req-1\"}");
            } else if (key.equals("GET " + start + "cases/absent")) {
                respond(exchange, 404, "{\"code\":\"NOT_FOUND\",\"message\":\"Case not found\"}");
            } else if (responses.containsKey(key)) {
                respond(exchange, key.startsWith("POST ") ? 201 : 200, responses.get(key));
            } else {
                respond(exchange, 400, "{\"message\":\"unexpected test request\"}");
            }
        });
        Config config = Config.builder().baseUrl(baseUri + "/gateway/client-api/")
            .tokenUrl(baseUri + "/oauth2/token").clientId("client").clientSecret("secret").build();
        try (OperonClient client = new OperonClient(config)) {
            var settings = client.getObservationConfiguration();
            assertEquals("observation", settings.operationMode());
            assertEquals(List.of("s2", "s1"), settings.statesForSystem("sys").stream().map(Observations.ObservationCatalogEntry::id).toList());
            assertEquals(List.of(), settings.statesForSystem("unmapped"));
            assertEquals(List.of(), settings.statesForSystem("SYS"));
            assertEquals("q", client.listObservationResources().get(0).resourceId());
            client.submitFlatMovement(new Observations.FlatMovementRequest(
                "event", "source", occurred, null, 0L, "REVIEW", null, null, null, "sys", null, null, null, null
            ));
            client.submitFlatAssignment(new Observations.FlatAssignmentRequest(
                "event", "source", occurred, null, null, "set", "q", "clear", null
            ));
            var saved = client.submitFlatDecision(new Observations.FlatDecisionRequest(
                "event", "source", occurred, "r", null, "CUSTOM", null, null, null, null, null, null, null, null, "line"
            ));
            assertEquals("accepted", saved.status());
            var cases = client.listObservationCases();
            var first = cases.get(0);
            assertEquals(new Observations.ObservationCaseResourceId(true, null), first.queueResourceId());
            assertEquals(new Observations.ObservationCaseResourceId(false, null), first.assigneeResourceId());
            assertEquals(new Observations.ObservationCaseResourceId(true, "r"), cases.get(1).assigneeResourceId());
            assertEquals(Json.mapper().readTree(summary), Json.mapper().valueToTree(first));
            assertEquals(first, client.getObservationCase(caseId).orElseThrow());
            assertTrue(client.getObservationCase("absent").isEmpty());
            var history = client.getObservationCaseHistory(caseId).stateHistory();
            assertEquals(0L, history.get(0).activeTimeSeconds());
            assertEquals(occurred, history.get(0).timestamp());
            assertTrue(history.get(0).timestamp().isBefore(history.get(1).timestamp()));
            assertEquals("decision", history.get(1).type());
            assertEquals("line", history.get(1).decisionMetadata().childId());
            OperonApiException missing = assertThrows(OperonApiException.class, () -> client.getObservationReceipt(saved.receiptId()));
            assertEquals(404, missing.getStatusCode());
            assertEquals("NOT_FOUND", missing.getCode());
            assertEquals("req-1", missing.getRequestId());
        }
        String fields = "\"eventCorrelationId\":\"event\",\"caseCorrelationId\":\"source\",\"occurredAt\":\"" + stamp + "\",";
        Map<String, String> writes = Map.of(
            "movements", "\"stateCode\":\"REVIEW\",\"systemId\":\"sys\",\"activeTimeSeconds\":0",
            "assignments", "\"queueOperation\":\"set\",\"queueResourceId\":\"q\",\"assigneeOperation\":\"clear\"",
            "decisions", "\"decisionCode\":\"CUSTOM\",\"childId\":\"line\",\"actorResourceId\":\"r\""
        );
        for (var write : writes.entrySet()) {
            assertEquals(Json.mapper().readTree("{" + fields + write.getValue() + "}"),
                Json.mapper().readTree(requests.get("POST " + start + write.getKey())));
        }
        assertTrue(authorizations.values().stream().allMatch(value -> value.equals("Bearer " + token)));
        assertEquals(1, tokenCalls.get());
    }

    @Test
    void workflowReportsTaggedEventsAndOmitsBlankEventIds() throws Exception {
        String start = "/client-api/v2/workstreams/ws/";
        String timestamp = "2026-11-25T21:14:27.815824798Z";
        Instant occurredAt = Instant.parse(timestamp);
        List<JsonNode> requests = new java.util.concurrent.CopyOnWriteArrayList<>();
        List<String> paths = new java.util.concurrent.CopyOnWriteArrayList<>();
        List<String> authorization = new java.util.concurrent.CopyOnWriteArrayList<>();
        server.createContext(start, exchange -> {
            paths.add(exchange.getRequestMethod() + " " + exchange.getRequestURI());
            authorization.add(exchange.getRequestHeaders().getFirst("Authorization"));
            JsonNode request = Json.mapper().readTree(exchange.getRequestBody());
            requests.add(request);
            String sourceEventId = request.path("eventCorrelationId").asText("generated");
            respond(exchange, 202, Json.mapper().writeValueAsString(Map.of(
                "receiptId", "receipt-1", "sourceEventId", sourceEventId, "status", "accepted",
                "caseCorrelationId", "REQ-001", "caseId", "case-1", "acceptedAt", timestamp
            )));
        });
        Config config = providerConfig(() -> token("bearer", null, "ws")).build();
        try (OperonClient client = new OperonClient(config)) {
            var workflow = client.workstream();
            var first = workflow.createCase(
                Movement.builder("REQ-001", occurredAt)
                    .eventCorrelationId("REQ-001-0001")
                    .actorExternalId("requester")
                    .actorName("Maya Patel")
                    .stateCode("DRAFT")
                    .stateName("Draft")
                    .build(),
                "lineOfBusiness:Services", "customerCategory:Enterprise"
            );
            assertEquals("REQ-001-0001", first.sourceEventId());
            assertEquals("case-1", first.caseId());
            assertEquals("REQ-001", first.caseCorrelationId());
            assertEquals("accepted", first.status());
            assertEquals(occurredAt, first.acceptedAt());

            var movement = workflow.reportMovement(Movement.builder("REQ-001", occurredAt)
                .actorResourceId("r")
                .actorName("Maya Patel")
                .activeTimeSeconds(0)
                .stateId("s")
                .systemId("sys")
                .reasonCode("READY")
                .reasonName("Ready")
                .build());
            assertEquals("generated", movement.sourceEventId());

            var assignment = workflow.reportAssignment(Assignment.builder("REQ-001", occurredAt)
                .eventCorrelationId(" \t")
                .actorExternalId("coordinator")
                .queueOperation(AssignmentOperation.SET)
                .queueExternalId("review")
                .queueName("Review Queue")
                .assigneeOperation(AssignmentOperation.SET)
                .assigneeExternalId("reviewer")
                .assigneeName("Elena Ruiz")
                .build(), "team:Review");
            assertEquals("generated", assignment.sourceEventId());

            var decision = workflow.reportDecision(Decision.builder("REQ-001", occurredAt)
                .eventCorrelationId(" REQ-001-0007 ")
                .decisionTypeId("d")
                .childId("item-1")
                .build(), "priority:expedited");
            assertEquals(" REQ-001-0007 ", decision.sourceEventId());

            workflow.reportAssignment(Assignment.builder("REQ-001", occurredAt)
                .assigneeOperation(AssignmentOperation.CLEAR)
                .build());
            workflow.reportDecision(Decision.builder("REQ-001", occurredAt)
                .eventCorrelationId("")
                .decisionCode("APPROVED")
                .build());
        }
        assertEquals(
            List.of("movements", "movements", "assignments", "decisions", "assignments", "decisions")
                .stream().map(resource -> "POST " + start + resource).toList(),
            paths
        );
        assertTrue(authorization.stream().allMatch("Bearer bearer"::equals));
        List<String> bodies = List.of(
            """
                "eventCorrelationId":"REQ-001-0001","actorExternalId":"requester","actorName":"Maya Patel",
                "stateCode":"DRAFT","stateName":"Draft","tags":["lineOfBusiness:Services","customerCategory:Enterprise"]
                """,
            """
                "actorResourceId":"r","actorName":"Maya Patel","activeTimeSeconds":0,"stateId":"s","systemId":"sys",
                "reasonCode":"READY","reasonName":"Ready"
                """,
            """
                "actorExternalId":"coordinator","queueOperation":"set","queueExternalId":"review",
                "queueName":"Review Queue","assigneeOperation":"set","assigneeExternalId":"reviewer",
                "assigneeName":"Elena Ruiz","tags":["team:Review"]
                """,
            """
                "eventCorrelationId":" REQ-001-0007 ","decisionTypeId":"d","childId":"item-1","tags":["priority:expedited"]
                """,
            "\"assigneeOperation\":\"clear\"",
            "\"decisionCode\":\"APPROVED\""
        );
        for (int i = 0; i < bodies.size(); i++) {
            assertEquals(Json.mapper().readTree(
                "{\"caseCorrelationId\":\"REQ-001\",\"occurredAt\":\"" + timestamp + "\"," + bodies.get(i) + "}"
            ), requests.get(i));
        }
    }

    @Test
    void workflowReadsConfigurationCasesAndReceipts() throws Exception {
        String start = "/client-api/v2/workstreams/ws/";
        String correlationId = "1 +/é";
        String summary = """
            {"id":"case-1","correlationId":"1 +/é","lastKnownStateId":"s1","assigneeResourceId":"r"}
            """;
        var expected = Map.of(
            "GET " + start + "configuration", """
                {"workstreamId":"ws","name":"Request Review","capabilities":{"assignments":true},
                 "states":[{"id":"s1","displayName":"Draft"}],"systems":[{"id":"sys","stateIds":["unknown","s1"]}],
                 "movementReasons":[],"decisionTypes":[],"decisionReasons":[],
                 "resources":[{"resourceId":"r","externalId":"reviewer","externalSource":"did:example:claims"}]}
                """,
            "GET " + start + "resources", "{\"resources\":[{\"resourceId\":\"r\",\"displayName\":\"Reviewer\"}]}",
            "GET " + start + "cases", "{\"cases\":[" + summary + "]}",
            "GET " + start + "cases/case-1", summary,
            "POST " + start + "cases/lookup", summary,
            "GET " + start + "cases/case-1/history", """
                {"case":{"caseId":"case-1","currentState":"Draft","stateHistory":[
                 {"eventId":"event-1","timestamp":"2026-11-25T21:14:27Z","type":"assignment",
                  "assigneeExternalId":"reviewer","activeTimeSeconds":0}
                ]}}
                """,
            "GET " + start + "receipts/receipt-1", """
                {"receiptId":"receipt-1","caseId":"case-1","sourceEventId":"event-1",
                 "caseCorrelationId":"1 +/é","status":"failed","failureCode":"REJECTED"}
                """
        );
        Map<String, String> requests = new ConcurrentHashMap<>();
        server.createContext("/client-api/v2/workstreams/", exchange -> {
            String key = exchange.getRequestMethod() + " " + exchange.getRequestURI();
            requests.put(key, new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            if (expected.containsKey(key)) {
                respond(exchange, 200, expected.get(key));
            } else if (key.equals("GET " + start + "cases/absent")) {
                respond(exchange, 404, """
                    {"code":"NOT_FOUND","message":"Case not found","request_id":"req-2","details":{"caseId":"absent"}}
                    """);
            } else {
                respond(exchange, 404, "{\"code\":\"NOT_FOUND\",\"message\":\"Workstream not found\"}");
            }
        });
        Config config = providerConfig(() -> token("bearer", null, "ws")).build();
        try (OperonClient client = new OperonClient(config)) {
            var workflow = client.workstream();
            var settings = workflow.getConfiguration();
            assertEquals("Request Review", settings.name());
            assertEquals("reviewer", settings.resources().get(0).externalId());
            assertTrue(settings.capabilities().assignments());
            assertEquals(List.of("s1"), settings.statesForSystem("sys").stream()
                .map(Observations.ObservationCatalogEntry::id).toList());
            assertEquals("Reviewer", workflow.listResources().get(0).displayName());
            var first = workflow.listCases().get(0);
            assertEquals(first, workflow.getCase("case-1"));
            assertEquals(first, workflow.lookupCaseByCorrelationId(correlationId));
            var history = workflow.getCaseHistory("case-1");
            assertEquals("Draft", history.currentState());
            assertEquals("reviewer", history.stateHistory().get(0).assigneeExternalId());
            assertEquals(0L, history.stateHistory().get(0).activeTimeSeconds());
            var receipt = workflow.getReceipt("receipt-1");
            assertEquals("event-1", receipt.sourceEventId());
            assertEquals("case-1", receipt.caseId());
            assertEquals("REJECTED", receipt.failureCode());
            var missing = assertThrows(OperonApiException.class, () -> workflow.getCase("absent"));
            assertEquals(404, missing.getStatusCode());
            assertEquals("NOT_FOUND", missing.getCode());
            assertEquals("req-2", missing.getRequestId());
            assertEquals("absent", missing.getDetails().path("caseId").asText());
            assertTrue(client.getObservationCase("absent").isEmpty());
            var missingScope = assertThrows(OperonApiException.class, () -> client.getObservationCase("absent", "other"));
            assertEquals("Workstream not found", missingScope.getMessage());
            assertThrows(OperonException.class, () -> workflow.getCase(".."));
            assertThrows(OperonException.class, () -> workflow.getCaseHistory(""));
        }
        assertEquals(Json.mapper().readTree("{\"correlationId\":\"1 +/é\"}"),
            Json.mapper().readTree(requests.get("POST " + start + "cases/lookup")));
        assertTrue(requests.keySet().containsAll(expected.keySet()));
        assertEquals(expected.size() + 2, requests.size());
    }

    @Test
    void participantStateIdsSurviveClientPatAndCachePaths() throws Exception {
        String participants = """
            [{"id":"mapped","did":"did:test:mapped","stateIds":["s2","s1"]},
             {"id":"empty","did":"did:test:empty","stateIds":[]},
             {"id":"omitted","did":"did:test:omitted"}]
            """;
        participantsHandler.delegate = exchange -> respond(exchange, 200, "{\"data\":" + participants + "}");
        workstreamParticipantsHandler.delegate = exchange -> respond(exchange, 200, "{\"participants\":" + participants + "}");
        Config config = Config.builder().baseUrl(baseUri + "/client-api").tokenUrl(baseUri + "/oauth2/token")
            .clientId("client").clientSecret("secret").build();
        try (OperonClient client = new OperonClient(config)) {
            var summaries = client.participants().stream().collect(java.util.stream.Collectors.toMap(ParticipantSummary::id, item -> item));
            assertEquals(List.of("s2", "s1"), summaries.get("mapped").stateIds());
            assertEquals(List.of(), summaries.get("empty").stateIds());
            assertNull(summaries.get("omitted").stateIds());
            assertThrows(UnsupportedOperationException.class, () -> summaries.get("mapped").stateIds().add("mutation"));
            var direct = client.getWorkstreamParticipants();
            assertEquals(List.of("s2", "s1"), direct.participants().get(0).stateIds());
            assertEquals(direct, PatHelpers.fetchWorkstreamParticipants(
                new WorkstreamDataConfig(baseUri + "/client-api", HttpClient.newHttpClient()), buildToken()
            ));
        }
    }

    private Config.Builder providerConfig(TokenProvider provider) {
        return Config.builder()
            .baseUrl(baseUri + "/client-api")
            .tokenProvider(provider)
            .httpClient(HttpClient.newHttpClient());
    }

    private void installTokenScopedCatalog() {
        interactionsHandler.delegate = exchange -> {
            String token = bearerToken(exchange);
            lastInteractionsAuthorization = exchange.getRequestHeaders().getFirst("Authorization");
            catalogRequests.incrementAndGet();
            respond(exchange, 200,
                "{\"data\":[{\"id\":\"intr-" + token
                    + "\",\"workstreamId\":\"wstr-1\",\"sourceParticipantId\":\"part-1\","
                    + "\"targetParticipantId\":\"part-2\"}],\"totalCount\":1}");
        };
        participantsHandler.delegate = exchange -> respond(exchange, 200,
            "{\"data\":[{\"id\":\"part-1\",\"did\":\"did:test:source\"},"
                + "{\"id\":\"part-2\",\"did\":\"did:test:target\"}],\"totalCount\":2}");
    }

    private static String bearerToken(HttpExchange exchange) {
        String authorization = exchange.getRequestHeaders().getFirst("Authorization");
        return authorization == null ? "missing" : authorization.substring("Bearer ".length());
    }

    private static Token token(String accessToken, String participantDid, String workstreamId) {
        return new Token(
            accessToken,
            participantDid,
            null,
            workstreamId,
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            0L,
            (Instant) null
        );
    }

    private static TokenProvider tokenProvider(Token token) {
        return () -> token;
    }

    private static final class RotatingProvider implements TokenProvider {
        private final List<Token> tokens;
        private final AtomicInteger calls = new AtomicInteger();

        private RotatingProvider(Token... tokens) {
            this.tokens = List.of(tokens);
        }

        @Override
        public Token token() {
            int index = calls.getAndIncrement();
            return tokens.get(Math.min(index, tokens.size() - 1));
        }

        private int calls() {
            return calls.get();
        }
    }
}
