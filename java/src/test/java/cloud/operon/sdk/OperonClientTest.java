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
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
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
            .sessionHeartbeatUrl(baseUri + "/client-api/v1/session/heartbeat")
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
