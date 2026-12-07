#pragma warning disable xUnit1031
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Operon.Sdk.Auth;
using Operon.Sdk.Errors;
using Operon.Sdk.Models;
using Operon.Sdk.Tests.Helpers;
using Xunit;

namespace Operon.Sdk.Tests;

public sealed class OperonClientTests
{
    [Fact]
    public async Task SubmitTransactionAsync_SelfSignsAndSendsActorAssigneeFields()
    {
        var config = new OperonConfig("client", "secret");
        var handler = new StubHttpMessageHandler();

        handler.Enqueue(_ => StubHttpMessageHandler.Json(HttpStatusCode.OK, new
        {
            access_token = BuildToken(new { participant_did = "did:test:source", workstream_id = "wstr-1" }),
            expires_in = 300
        }));

        handler.Enqueue(request =>
        {
            Assert.EndsWith("/v1/interactions", request.RequestUri!.AbsolutePath, StringComparison.Ordinal);
            return StubHttpMessageHandler.Json(HttpStatusCode.OK, new
            {
                data = new[]
                {
                    new
                    {
                        id = "int-123",
                        workstreamId = "wstr-1",
                        sourceParticipantId = "part-1",
                        targetParticipantId = "part-2"
                    }
                }
            });
        });

        handler.Enqueue(request =>
        {
            Assert.EndsWith("/v1/participants", request.RequestUri!.AbsolutePath, StringComparison.Ordinal);
            return StubHttpMessageHandler.Json(HttpStatusCode.OK, new
            {
                data = new[]
                {
                    new { id = "part-1", did = "did:test:source" },
                    new { id = "part-2", did = "did:test:target" }
                }
            });
        });

        handler.Enqueue(_ => StubHttpMessageHandler.Json(HttpStatusCode.OK, new
        {
            signature = new
            {
                algorithm = "EdDSA",
                value = "signed-value",
                keyId = string.Empty
            }
        }));

        handler.Enqueue(request =>
        {
            Assert.EndsWith("/v1/transactions", request.RequestUri!.AbsolutePath, StringComparison.Ordinal);
            var body = ReadJsonBody(request);
            Assert.Equal("wstr-1", body.GetProperty("workstreamId").GetString());
            Assert.Equal("int-123", body.GetProperty("interactionId").GetString());
            Assert.False(body.TryGetProperty("interactionSourceCode", out _));
            Assert.Equal("did:test:source", body.GetProperty("sourceDid").GetString());
            Assert.Equal("did:test:target", body.GetProperty("targetDid").GetString());
            Assert.Equal("agent-1", body.GetProperty("actorExternalId").GetString());
            Assert.Equal("crm", body.GetProperty("actorExternalSource").GetString());
            Assert.Equal("owner-2", body.GetProperty("assigneeExternalId").GetString());
            Assert.Equal("crm", body.GetProperty("assigneeExternalSource").GetString());
            Assert.Equal("did:test:source#keys-1", body.GetProperty("signature").GetProperty("keyId").GetString());
            Assert.Equal(42, body.GetProperty("activeTimeSeconds").GetInt32());
            Assert.Equal(
                new[] { "lead", "priority" },
                body.GetProperty("tags").EnumerateArray().Select(tag => tag.GetString()).ToArray());

            return StubHttpMessageHandler.Json(HttpStatusCode.OK, new
            {
                id = "txn-1",
                correlationId = "corr-1",
                workstreamId = "wstr-1",
                interactionId = "int-123",
                timestamp = DateTimeOffset.UtcNow,
                sourceDid = "did:test:source",
                targetDid = "did:test:target",
                signature = new { algorithm = "EdDSA", value = "signed-value", keyId = "did:test:source#keys-1" },
                activeTimeSeconds = 42,
                payloadHash = body.GetProperty("payloadHash").GetString(),
                status = "PENDING",
                createdAt = DateTimeOffset.UtcNow,
                updatedAt = DateTimeOffset.UtcNow
            });
        });

        using var httpClient = new HttpClient(handler)
        {
            BaseAddress = config.BaseUri,
            Timeout = config.HttpTimeout
        };

        var client = new OperonClient(config, httpClient);
        var result = await client.SubmitTransactionAsync(new TransactionRequest
        {
            CorrelationId = "corr-1",
            InteractionId = "int-123",
            PayloadBytes = Encoding.UTF8.GetBytes("{\"lead\":1}"),
            ActorExternalId = "agent-1",
            ActorExternalDisplayName = "Agent One",
            ActorExternalSource = "crm",
            AssigneeExternalId = "owner-2",
            AssigneeExternalDisplayName = "Owner Two",
            AssigneeExternalSource = "crm",
            ActiveTimeSeconds = 42,
            Tags = new[] { " lead ", "priority" }
        }, CancellationToken.None);

        Assert.Equal("txn-1", result.Id);
        Assert.Equal("wstr-1", result.WorkstreamId);
        Assert.Equal("wstr-1", result.ChannelId);
        Assert.Equal("signed-value", result.Signature.Value);
        Assert.Equal(42, result.ActiveTimeSeconds);
    }

    [Fact]
    public async Task SubmitTransactionAsync_UsesManualSignatureWhenSelfSignDisabled()
    {
        var config = new OperonConfig("client", "secret", disableSelfSign: true);
        var handler = new StubHttpMessageHandler();

        handler.Enqueue(_ => StubHttpMessageHandler.Json(HttpStatusCode.OK, new
        {
            access_token = BuildToken(new { participant_did = "did:test:src", workstream_id = "wstr-9" }),
            expires_in = 300
        }));
        handler.Enqueue(_ => StubHttpMessageHandler.Json(HttpStatusCode.OK, new
        {
            data = new[]
            {
                new
                {
                    id = "int-999",
                    workstreamId = "wstr-9",
                    sourceParticipantId = "part-1",
                    targetParticipantId = "part-2"
                }
            }
        }));
        handler.Enqueue(_ => StubHttpMessageHandler.Json(HttpStatusCode.OK, new
        {
            data = new[]
            {
                new { id = "part-1", did = "did:test:src" },
                new { id = "part-2", did = "did:test:dst" }
            }
        }));

        handler.Enqueue(request =>
        {
            var body = ReadJsonBody(request);
            Assert.Equal("manual", body.GetProperty("signature").GetProperty("value").GetString());
            Assert.Equal("wstr-9", body.GetProperty("workstreamId").GetString());
            Assert.Equal("int-999", body.GetProperty("interactionId").GetString());
            Assert.False(body.TryGetProperty("interactionSourceCode", out _));

            return StubHttpMessageHandler.Json(HttpStatusCode.OK, new
            {
                id = "txn-2",
                correlationId = "corr-2",
                workstreamId = "wstr-9",
                interactionId = "int-999",
                timestamp = DateTimeOffset.UtcNow,
                sourceDid = "did:test:src",
                targetDid = "did:test:dst",
                signature = new { algorithm = "EdDSA", value = "manual", keyId = "did:test:src#keys-1" },
                payloadHash = body.GetProperty("payloadHash").GetString(),
                status = "PENDING",
                createdAt = DateTimeOffset.UtcNow,
                updatedAt = DateTimeOffset.UtcNow
            });
        });

        using var httpClient = new HttpClient(handler)
        {
            BaseAddress = config.BaseUri,
            Timeout = config.HttpTimeout
        };

        var client = new OperonClient(config, httpClient);
        var result = await client.SubmitTransactionAsync(new TransactionRequest
        {
            CorrelationId = "corr-2",
            ChannelId = "wstr-9",
            InteractionId = "int-999",
            SourceDid = "did:test:src",
            TargetDid = "did:test:dst",
            PayloadHash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            Signature = new Signature { Algorithm = "EdDSA", Value = "manual" }
        }, CancellationToken.None);

        Assert.Equal("manual", result.Signature.Value);
        Assert.Equal("wstr-9", result.WorkstreamId);
    }

    [Fact]
    public async Task GeneratesAndValidatesSignatureHeaders()
    {
        var config = new OperonConfig("client", "secret", signingAlgorithm: "ES256");
        var handler = new StubHttpMessageHandler();

        handler.Enqueue(_ => StubHttpMessageHandler.Json(HttpStatusCode.OK, new
        {
            access_token = BuildToken(new { participant_did = "did:test:source", workstream_id = "wstr-1" }),
            expires_in = 300
        }));

        handler.Enqueue(_ => StubHttpMessageHandler.Json(HttpStatusCode.OK, new
        {
            signature = new { algorithm = "ES256", value = "sig-value", keyId = "did:test:source#keys-1" }
        }));

        handler.Enqueue(request =>
        {
            Assert.EndsWith("/v1/dids/did%3Atest%3Asource/signature/verify", request.RequestUri!.AbsolutePath, StringComparison.Ordinal);
            return StubHttpMessageHandler.Json(HttpStatusCode.OK, new
            {
                status = "VALID",
                message = "ok",
                did = "did:test:source",
                payloadHash = "x",
                algorithm = "ES256",
                keyId = "did:test:source#keys-1"
            });
        });

        using var httpClient = new HttpClient(handler)
        {
            BaseAddress = config.BaseUri,
            Timeout = config.HttpTimeout
        };

        var client = new OperonClient(config, httpClient);
        var payload = Encoding.UTF8.GetBytes("{\"demo\":true}");

        var headers = await client.GenerateSignatureHeadersAsync(payload);
        Assert.Equal("did:test:source", headers["X-Operon-DID"]);

        var result = await client.ValidateSignatureHeadersAsync(payload, headers);
        Assert.Equal("VALID", result.Status);
    }

    [Fact]
    public async Task GetWorkstreamInteractions_UsesTokenScopedWorkstream()
    {
        var config = new OperonConfig("client", "secret");
        var handler = new StubHttpMessageHandler();

        handler.Enqueue(_ => StubHttpMessageHandler.Json(HttpStatusCode.OK, new
        {
            access_token = BuildToken(new { participant_did = "did:test:123", workstream_id = "wstr-abc" }),
            expires_in = 300
        }));

        handler.Enqueue(request =>
        {
            Assert.EndsWith("/v1/workstreams/wstr-abc/interactions", request.RequestUri!.AbsolutePath, StringComparison.Ordinal);
            return StubHttpMessageHandler.Json(HttpStatusCode.OK, new
            {
                interactions = new[]
                {
                    new { id = "int-1", workstreamId = "wstr-abc", sourceCode = "CLIENT-REVIEW" }
                },
                totalCount = 1,
                page = 1,
                pageSize = 1000,
                hasMore = false
            });
        });

        using var httpClient = new HttpClient(handler)
        {
            BaseAddress = config.BaseUri,
            Timeout = config.HttpTimeout
        };

        var client = new OperonClient(config, httpClient);
        var response = await client.GetWorkstreamInteractionsAsync();

        Assert.Single(response.Interactions);
        Assert.Equal("int-1", response.Interactions[0].Id);
        Assert.Equal("CLIENT-REVIEW", response.Interactions[0].SourceCode);
        Assert.Same(response.Interactions[0], response.FindInteractionBySourceCode(" client-review "));
    }

    [Fact]
    public async Task HeartbeatForcesTokenRefreshOnUnauthorized()
    {
        var tokenProvider = new RefreshableStubTokenProvider();
        var config = new OperonConfig(
            sessionHeartbeatInterval: TimeSpan.FromMilliseconds(50),
            sessionHeartbeatTimeout: TimeSpan.FromMilliseconds(100),
            tokenProvider: tokenProvider);

        var handler = new StubHttpMessageHandler();
        handler.Enqueue(_ => new HttpResponseMessage(HttpStatusCode.Unauthorized));
        for (var i = 0; i < 5; i++)
        {
            handler.Enqueue(_ => new HttpResponseMessage(HttpStatusCode.OK));
        }

        using var httpClient = new HttpClient(handler)
        {
            BaseAddress = config.BaseUri,
            Timeout = config.HttpTimeout
        };

        await using var client = new OperonClient(config, httpClient);
        await client.InitAsync();
        await Task.Delay(200);

        Assert.True(tokenProvider.ForceRefreshCount >= 1);
    }

    [Fact]
    public async Task HeartbeatTimeoutCoversProviderAcquisition()
    {
        var provider = new BlockingTokenProvider(blockOnCall: 2);
        var config = new OperonConfig(
            sessionHeartbeatInterval: TimeSpan.FromSeconds(10),
            sessionHeartbeatTimeout: TimeSpan.FromMilliseconds(100),
            tokenProvider: provider);
        var handler = new StubHttpMessageHandler();

        using var httpClient = CreateHttpClient(config, handler);
        await using var client = new OperonClient(config, httpClient);

        await client.InitAsync();
        await provider.CancellationObserved.Task.WaitAsync(TimeSpan.FromSeconds(2));

        Assert.Equal(2, provider.GetTokenCount);
    }

    [Fact]
    public async Task HeartbeatTimeoutCoversUnauthorizedRefresh()
    {
        var provider = new BlockingRefreshTokenProvider();
        var config = new OperonConfig(
            sessionHeartbeatInterval: TimeSpan.FromSeconds(10),
            sessionHeartbeatTimeout: TimeSpan.FromMilliseconds(100),
            tokenProvider: provider);
        var handler = new StubHttpMessageHandler();
        handler.Enqueue(_ => new HttpResponseMessage(HttpStatusCode.Unauthorized));

        using var httpClient = CreateHttpClient(config, handler);
        await using var client = new OperonClient(config, httpClient);

        await client.InitAsync();
        await provider.RefreshCancellationObserved.Task.WaitAsync(TimeSpan.FromSeconds(2));

        Assert.Equal(1, provider.ForceRefreshCount);
    }

    [Fact]
    public async Task SubmitTransactionAsync_UsesOneOperationTokenForSignAndSubmit()
    {
        var provider = new QueueTokenProvider(
            Token("init-token", "did:test:init", "wstr-1"),
            Token("catalog-token", "did:test:catalog", "wstr-1"),
            Token("operation-token", "did:test:operation", "wstr-1"));
        var config = new OperonConfig(tokenProvider: provider);
        var handler = new StubHttpMessageHandler();
        EnqueueCatalog(handler, "int-rotation", "wstr-1", "did:test:source", "did:test:target");

        var operationBearers = new List<string?>();
        handler.Enqueue(request =>
        {
            Assert.EndsWith("/v1/dids/self/sign", request.RequestUri!.AbsolutePath, StringComparison.Ordinal);
            operationBearers.Add(request.Headers.Authorization?.Parameter);
            return StubHttpMessageHandler.Json(HttpStatusCode.OK, new
            {
                signature = new { algorithm = "EdDSA", value = "signed", keyId = "did:test:operation#keys-1" }
            });
        });
        handler.Enqueue(request =>
        {
            Assert.EndsWith("/v1/transactions", request.RequestUri!.AbsolutePath, StringComparison.Ordinal);
            operationBearers.Add(request.Headers.Authorization?.Parameter);
            return TransactionResponse(ReadJsonBody(request), "txn-rotation");
        });

        using var httpClient = CreateHttpClient(config, handler);
        await using var client = new OperonClient(config, httpClient);

        var result = await client.SubmitTransactionAsync(new TransactionRequest
        {
            CorrelationId = "corr-rotation",
            InteractionId = "int-rotation",
            PayloadBytes = Encoding.UTF8.GetBytes("rotation")
        });

        Assert.Equal("txn-rotation", result.Id);
        Assert.Equal(new[] { "operation-token", "operation-token" }, operationBearers);
        Assert.Equal(3, provider.GetTokenCount);
    }

    [Fact]
    public async Task SubmitTransactionAsync_RejectsMissingDidFromCurrentTokenBeforeSigning()
    {
        var provider = new QueueTokenProvider(
            Token("init-token", "did:test:stale", "wstr-1"),
            Token("catalog-token", "did:test:stale", "wstr-1"),
            Token("operation-token", participantDid: null, workstreamId: "wstr-1"));
        var config = new OperonConfig(tokenProvider: provider);
        var handler = new StubHttpMessageHandler();
        var requestedPaths = new List<string>();
        EnqueueCatalog(
            handler,
            "int-no-did",
            "wstr-1",
            "did:test:source",
            "did:test:target",
            requestedPaths);

        using var httpClient = CreateHttpClient(config, handler);
        await using var client = new OperonClient(config, httpClient);

        var error = await Assert.ThrowsAsync<ValidationException>(() =>
            client.SubmitTransactionAsync(new TransactionRequest
            {
                CorrelationId = "corr-no-did",
                InteractionId = "int-no-did",
                PayloadBytes = Encoding.UTF8.GetBytes("missing-did")
            }));

        Assert.Contains("participant DID unavailable on access token", error.Message);
        Assert.Equal(3, provider.GetTokenCount);
        Assert.DoesNotContain(requestedPaths, path => path.EndsWith("/v1/dids/self/sign", StringComparison.Ordinal));
        Assert.Equal(2, requestedPaths.Count);
    }

    [Fact]
    public async Task OperationBoundariesObserveProviderTokenRotation()
    {
        var rotatedBearer = BuildToken(new
        {
            participant_did = " did:test:current ",
            workstream_id = " workstream-current "
        });
        var provider = new QueueTokenProvider(
            Token("init-token", "did:test:stale", "workstream-stale"),
            new AccessToken { Value = $"  {rotatedBearer}  " });
        var config = new OperonConfig(tokenProvider: provider);
        var handler = new StubHttpMessageHandler();
        handler.Enqueue(request =>
        {
            Assert.EndsWith("/v1/workstreams/workstream-current", request.RequestUri!.AbsolutePath, StringComparison.Ordinal);
            Assert.Equal(rotatedBearer, request.Headers.Authorization?.Parameter);
            return StubHttpMessageHandler.Json(HttpStatusCode.OK, new { id = "workstream-current" });
        });

        using var httpClient = CreateHttpClient(config, handler);
        await using var client = new OperonClient(config, httpClient);

        var result = await client.GetWorkstreamAsync();

        Assert.Equal("workstream-current", result.Id);
        Assert.Equal(2, provider.GetTokenCount);
    }

    [Fact]
    public async Task CatalogCacheReloadsWhenNormalizedTokenWorkstreamScopeChanges()
    {
        var provider = new QueueTokenProvider(
            Token("scope-a-init", "did:test:source-a", " scope-a "),
            Token("scope-a-catalog", "did:test:source-a", "scope-a"),
            Token("scope-b-init", "did:test:source-b", " scope-b "),
            Token("scope-b-catalog", "did:test:source-b", "scope-b"));
        var config = new OperonConfig(tokenProvider: provider);
        var handler = new StubHttpMessageHandler();

        EnqueueCatalog(handler, "int-scope-a", "scope-a", "did:test:source-a", "did:test:target-a");
        EnqueueCatalog(handler, "int-scope-b", "scope-b", "did:test:source-b", "did:test:target-b");

        using var httpClient = CreateHttpClient(config, handler);
        await using var client = new OperonClient(config, httpClient);

        var scopeA = await client.GetInteractionsAsync();
        var scopeB = await client.GetInteractionsAsync();

        Assert.Equal("int-scope-a", Assert.Single(scopeA).Id);
        Assert.Equal("int-scope-b", Assert.Single(scopeB).Id);
        Assert.Equal(4, provider.GetTokenCount);
    }

    [Fact]
    public async Task ObservationDecisionPostsSourceCodeAndReadsReceipt()
    {
        var provider = new StaticTokenProvider(Token("bearer", "did:test:source", "ws"));
        var config = new OperonConfig(tokenProvider: provider);
        var handler = new StubHttpMessageHandler();
        handler.Enqueue(request =>
        {
            Assert.Equal(HttpMethod.Post, request.Method);
            Assert.EndsWith("/v2/workstreams/ws/decisions", request.RequestUri!.AbsolutePath);
            Assert.Equal("Bearer bearer", request.Headers.Authorization!.ToString());
            using var document = JsonDocument.Parse(request.Content!.ReadAsStringAsync().GetAwaiter().GetResult());
            Assert.Equal("APPROVED", document.RootElement.GetProperty("decision").GetProperty("sourceCode").GetString());
            Assert.Equal(0, document.RootElement.GetProperty("sourceSequence").GetInt64());
            Assert.False(document.RootElement.TryGetProperty("reason", out _));
            return StubHttpMessageHandler.Json(HttpStatusCode.Accepted, new {
                receiptId = "r", sourceEventId = "e", caseCorrelationId = "c",
                acceptedAt = "2026-12-01T14:09:00Z", status = "accepted"
            });
        });
        using var httpClient = CreateHttpClient(config, handler);
        await using var client = new OperonClient(config, httpClient);
        var result = await client.SubmitDecisionAsync(new DecisionRequest {
            SourceEventId = "e", CaseCorrelationId = "c", OccurredAt = DateTimeOffset.Parse("2026-12-01T14:09:00Z"),
            SourceSequence = 0, Decision = new ObservationSourceValue { SourceCode = "APPROVED" }
        });
        Assert.Equal("r", result.ReceiptId);
    }

    [Fact]
    public async Task GetWorkstreamAsync_DecodesCompleteStateCatalog()
    {
        var provider = new StaticTokenProvider(Token("provider-token", "did:test:source", "wstr-state"));
        var config = new OperonConfig(tokenProvider: provider);
        var handler = new StubHttpMessageHandler();
        handler.Enqueue(request =>
        {
            Assert.EndsWith("/v1/workstreams/wstr-state", request.RequestUri!.AbsolutePath, StringComparison.Ordinal);
            return WorkstreamResponse();
        });

        using var httpClient = CreateHttpClient(config, handler);
        await using var client = new OperonClient(config, httpClient);

        var workstream = await client.GetWorkstreamAsync();

        Assert.Equal("state-1", workstream.DefaultStateId);
        Assert.NotNull(workstream.States);
        Assert.Equal("clinical", workstream.States![0].SourceCode);
        Assert.True(workstream.States[0].SlaClockStart);
        Assert.False(workstream.States[0].SlaClockStop);
        Assert.False(workstream.States[1].SlaClockStart);
        Assert.True(workstream.States[1].SlaClockStop);
    }

    [Fact]
    public async Task HeartbeatFallsBackToGetTokenWhenProviderIsNotRefreshable()
    {
        var provider = new SignalingTokenProvider(expectedCalls: 3);
        var config = new OperonConfig(
            sessionHeartbeatInterval: TimeSpan.FromSeconds(10),
            sessionHeartbeatTimeout: TimeSpan.FromSeconds(1),
            tokenProvider: provider);
        var handler = new StubHttpMessageHandler();
        var heartbeatRequests = 0;
        handler.Enqueue(request =>
        {
            Assert.EndsWith("/v2/session/heartbeat", request.RequestUri!.AbsolutePath, StringComparison.Ordinal);
            Interlocked.Increment(ref heartbeatRequests);
            return new HttpResponseMessage(HttpStatusCode.Unauthorized);
        });

        using var httpClient = CreateHttpClient(config, handler);
        await using var client = new OperonClient(config, httpClient);

        await client.InitAsync();
        await provider.ExpectedCallReached.Task.WaitAsync(TimeSpan.FromSeconds(2));
        await Task.Delay(100);

        Assert.Equal(3, provider.GetTokenCount);
        Assert.Equal(1, heartbeatRequests);
    }

    [Fact]
    public async Task SubmitTransactionAsync_SendsHashOnlyOmitsAbsentOptionalsAndPreservesExplicitZero()
    {
        var provider = new StaticTokenProvider(Token("provider-token", "did:test:source", "wstr-1"));
        var config = new OperonConfig(disableSelfSign: true, tokenProvider: provider);
        var handler = new StubHttpMessageHandler();
        EnqueueCatalog(handler, "int-wire", "wstr-1", "did:test:source", "did:test:target");
        handler.Enqueue(request =>
        {
            var body = ReadJsonBody(request);
            Assert.Equal("LPJNul-wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ", body.GetProperty("payloadHash").GetString());
            Assert.False(body.TryGetProperty("payloadData", out _));
            Assert.False(body.TryGetProperty("sourceCode", out _));
            Assert.False(body.TryGetProperty("interactionSourceCode", out _));
            Assert.False(body.TryGetProperty("roiClassification", out _));
            Assert.False(body.TryGetProperty("roiCost", out _));
            Assert.False(body.TryGetProperty("roiTime", out _));
            Assert.False(body.TryGetProperty("state", out _));
            Assert.False(body.TryGetProperty("stateLabel", out _));
            Assert.False(body.TryGetProperty("label", out _));
            Assert.False(body.TryGetProperty("tags", out _));
            Assert.False(body.TryGetProperty("actorExternalId", out _));
            Assert.False(body.TryGetProperty("assigneeExternalId", out _));
            Assert.False(body.TryGetProperty("customerId", out _));
            Assert.False(body.TryGetProperty("workspaceId", out _));
            Assert.False(body.TryGetProperty("createdBy", out _));
            Assert.Equal(0, body.GetProperty("activeTimeSeconds").GetInt32());
            Assert.Equal("state-1", body.GetProperty("stateId").GetString());
            return TransactionResponse(body, "txn-wire");
        });

        using var httpClient = CreateHttpClient(config, handler);
        await using var client = new OperonClient(config, httpClient);

        await client.SubmitTransactionAsync(new TransactionRequest
        {
            CorrelationId = "corr-wire",
            WorkstreamId = "wstr-1",
            InteractionId = "int-wire",
            SourceDid = "did:test:source",
            TargetDid = "did:test:target",
            PayloadBytes = Encoding.UTF8.GetBytes("hello"),
            ActiveTimeSeconds = 0,
            StateId = "state-1",
            Tags = new[] { " ", "\t" },
            Signature = new Signature
            {
                Algorithm = "EdDSA",
                Value = "manual",
                KeyId = "did:test:source#keys-1"
            }
        });
    }

    [Fact]
    public async Task SubmitTransactionAsync_RejectsNegativeActiveTime()
    {
        var provider = new StaticTokenProvider(Token("provider-token", "did:test:source", "wstr-1"));
        var config = new OperonConfig(disableSelfSign: true, tokenProvider: provider);
        var handler = new StubHttpMessageHandler();
        EnqueueCatalog(handler, "int-negative", "wstr-1", "did:test:source", "did:test:target");

        using var httpClient = CreateHttpClient(config, handler);
        await using var client = new OperonClient(config, httpClient);

        var error = await Assert.ThrowsAsync<ValidationException>(() =>
            client.SubmitTransactionAsync(new TransactionRequest
            {
                CorrelationId = "corr-negative",
                WorkstreamId = "wstr-1",
                InteractionId = "int-negative",
                SourceDid = "did:test:source",
                TargetDid = "did:test:target",
                PayloadHash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                ActiveTimeSeconds = -1,
                Signature = new Signature { Algorithm = "EdDSA", Value = "manual" }
            }));

        Assert.Contains("ActiveTimeSeconds cannot be negative", error.Message);
    }

    [Fact]
    public async Task SubmitTransactionAsync_PreservesServerStatusAndDetails()
    {
        var provider = new StaticTokenProvider(Token("provider-token", "did:test:source", "wstr-1"));
        var config = new OperonConfig(disableSelfSign: true, tokenProvider: provider);
        var handler = new StubHttpMessageHandler();
        EnqueueCatalog(handler, "int-error", "wstr-1", "did:test:source", "did:test:target");
        handler.Enqueue(_ => StubHttpMessageHandler.Json(HttpStatusCode.UnprocessableEntity, new
        {
            message = "state rejected",
            code = "invalid_state",
            details = new { stateId = "state-missing" }
        }));

        using var httpClient = CreateHttpClient(config, handler);
        await using var client = new OperonClient(config, httpClient);

        var error = await Assert.ThrowsAsync<OperonApiException>(() =>
            client.SubmitTransactionAsync(new TransactionRequest
            {
                CorrelationId = "corr-error",
                WorkstreamId = "wstr-1",
                InteractionId = "int-error",
                SourceDid = "did:test:source",
                TargetDid = "did:test:target",
                PayloadHash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                Signature = new Signature { Algorithm = "EdDSA", Value = "manual" }
            }));

        Assert.Equal(HttpStatusCode.UnprocessableEntity, error.StatusCode);
        Assert.Equal("invalid_state", error.Code);
        Assert.Equal("state rejected", error.Message);
        Assert.Equal("state-missing", error.Details!.Value.GetProperty("details").GetProperty("stateId").GetString());
    }

    private sealed class RefreshableStubTokenProvider : ITokenProvider, IRefreshableTokenProvider
    {
        private AccessToken _token = new()
        {
            Value = "stub-token",
            ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(5)
        };

        public int ForceRefreshCount { get; private set; }

        public Task<AccessToken> GetTokenAsync(CancellationToken cancellationToken)
            => Task.FromResult(_token);

        public Task<AccessToken> ForceRefreshAsync(CancellationToken cancellationToken)
        {
            ForceRefreshCount++;
            _token = new AccessToken
            {
                Value = $"refreshed-{ForceRefreshCount}",
                ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(5)
            };
            return Task.FromResult(_token);
        }
    }

    private sealed class QueueTokenProvider : ITokenProvider
    {
        private readonly Queue<AccessToken> _tokens;

        public QueueTokenProvider(params AccessToken[] tokens)
        {
            _tokens = new Queue<AccessToken>(tokens);
        }

        public int GetTokenCount { get; private set; }

        public Task<AccessToken> GetTokenAsync(CancellationToken cancellationToken)
        {
            GetTokenCount++;
            if (_tokens.Count == 0)
            {
                throw new InvalidOperationException("No token queued");
            }

            return Task.FromResult(_tokens.Dequeue());
        }
    }

    private sealed class BlockingTokenProvider : ITokenProvider
    {
        private readonly int _blockOnCall;

        public BlockingTokenProvider(int blockOnCall)
        {
            _blockOnCall = blockOnCall;
        }

        public int GetTokenCount { get; private set; }
        public TaskCompletionSource CancellationObserved { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public async Task<AccessToken> GetTokenAsync(CancellationToken cancellationToken)
        {
            GetTokenCount++;
            if (GetTokenCount != _blockOnCall)
            {
                return Token($"token-{GetTokenCount}", participantDid: null, workstreamId: null);
            }

            try
            {
                await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                CancellationObserved.TrySetResult();
                throw;
            }

            throw new InvalidOperationException("Blocking token acquisition completed unexpectedly");
        }
    }

    private sealed class BlockingRefreshTokenProvider : ITokenProvider, IRefreshableTokenProvider
    {
        public int ForceRefreshCount { get; private set; }
        public TaskCompletionSource RefreshCancellationObserved { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public Task<AccessToken> GetTokenAsync(CancellationToken cancellationToken)
            => Task.FromResult(Token("heartbeat-token", participantDid: null, workstreamId: null));

        public async Task<AccessToken> ForceRefreshAsync(CancellationToken cancellationToken)
        {
            ForceRefreshCount++;
            try
            {
                await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                RefreshCancellationObserved.TrySetResult();
                throw;
            }

            throw new InvalidOperationException("Blocking refresh completed unexpectedly");
        }
    }

    private sealed class StaticTokenProvider : ITokenProvider
    {
        private readonly AccessToken _token;

        public StaticTokenProvider(AccessToken token)
        {
            _token = token;
        }

        public int GetTokenCount { get; private set; }

        public Task<AccessToken> GetTokenAsync(CancellationToken cancellationToken)
        {
            GetTokenCount++;
            return Task.FromResult(_token);
        }
    }

    private sealed class SignalingTokenProvider : ITokenProvider
    {
        private readonly int _expectedCalls;

        public SignalingTokenProvider(int expectedCalls)
        {
            _expectedCalls = expectedCalls;
        }

        public int GetTokenCount { get; private set; }
        public TaskCompletionSource ExpectedCallReached { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public Task<AccessToken> GetTokenAsync(CancellationToken cancellationToken)
        {
            GetTokenCount++;
            if (GetTokenCount == _expectedCalls)
            {
                ExpectedCallReached.TrySetResult();
            }

            return Task.FromResult(Token($"token-{GetTokenCount}", participantDid: null, workstreamId: null));
        }
    }

    private static AccessToken Token(string value, string? participantDid, string? workstreamId)
        => new()
        {
            Value = value,
            ParticipantDid = participantDid,
            WorkstreamId = workstreamId,
            ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(5)
        };

    private static HttpClient CreateHttpClient(OperonConfig config, HttpMessageHandler handler)
        => new(handler)
        {
            BaseAddress = config.BaseUri,
            Timeout = config.HttpTimeout
        };

    private static void EnqueueCatalog(
        StubHttpMessageHandler handler,
        string interactionId,
        string workstreamId,
        string sourceDid,
        string targetDid,
        List<string>? requestedPaths = null)
    {
        handler.Enqueue(request =>
        {
            requestedPaths?.Add(request.RequestUri!.AbsolutePath);
            Assert.EndsWith("/v1/interactions", request.RequestUri!.AbsolutePath, StringComparison.Ordinal);
            return StubHttpMessageHandler.Json(HttpStatusCode.OK, new
            {
                data = new[]
                {
                    new
                    {
                        id = interactionId,
                        workstreamId,
                        sourceParticipantId = "part-source",
                        targetParticipantId = "part-target"
                    }
                }
            });
        });
        handler.Enqueue(request =>
        {
            requestedPaths?.Add(request.RequestUri!.AbsolutePath);
            Assert.EndsWith("/v1/participants", request.RequestUri!.AbsolutePath, StringComparison.Ordinal);
            return StubHttpMessageHandler.Json(HttpStatusCode.OK, new
            {
                data = new[]
                {
                    new { id = "part-source", did = sourceDid },
                    new { id = "part-target", did = targetDid }
                }
            });
        });
    }

    private static HttpResponseMessage TransactionResponse(JsonElement body, string transactionId)
        => StubHttpMessageHandler.Json(HttpStatusCode.OK, new
        {
            id = transactionId,
            correlationId = body.GetProperty("correlationId").GetString(),
            workstreamId = body.GetProperty("workstreamId").GetString(),
            interactionId = body.GetProperty("interactionId").GetString(),
            timestamp = body.GetProperty("timestamp").GetDateTime(),
            sourceDid = body.GetProperty("sourceDid").GetString(),
            targetDid = body.GetProperty("targetDid").GetString(),
            signature = body.GetProperty("signature"),
            payloadHash = body.GetProperty("payloadHash").GetString(),
            status = "received",
            createdAt = DateTimeOffset.UtcNow,
            updatedAt = DateTimeOffset.UtcNow
        });

    private static HttpResponseMessage WorkstreamResponse()
        => StubHttpMessageHandler.Json(HttpStatusCode.OK, new
        {
            id = "wstr-state",
            defaultStateId = "state-1",
            states = new[]
            {
                new
                {
                    id = "state-1",
                    name = "Review",
                    status = "active",
                    sourceCode = "clinical",
                    slaClockStart = true,
                    slaClockStop = false
                },
                new
                {
                    id = "state-2",
                    name = "Closed",
                    status = "inactive",
                    sourceCode = "closed",
                    slaClockStart = false,
                    slaClockStop = true
                }
            }
        });

    private static JsonElement ReadJsonBody(HttpRequestMessage request)
    {
        var raw = request.Content!.ReadAsStringAsync().GetAwaiter().GetResult();
        return JsonSerializer.Deserialize<JsonElement>(raw);
    }

    private static string BuildToken(object claims)
    {
        var header = Convert.ToBase64String(JsonSerializer.SerializeToUtf8Bytes(new { alg = "HS256", typ = "JWT" })).Trim('=').Replace('+', '-').Replace('/', '_');
        var payload = Convert.ToBase64String(JsonSerializer.SerializeToUtf8Bytes(claims)).Trim('=').Replace('+', '-').Replace('/', '_');
        return $"{header}.{payload}.signature";
    }
}
#pragma warning restore xUnit1031
