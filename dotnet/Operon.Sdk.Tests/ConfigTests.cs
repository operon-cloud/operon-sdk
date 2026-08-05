using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Operon.Sdk;
using Operon.Sdk.Auth;
using Operon.Sdk.Models;
using Xunit;

namespace Operon.Sdk.Tests;

public sealed class ConfigTests
{
    [Fact]
    public void DefaultsAreApplied()
    {
        var config = new OperonConfig("client", "secret");

        Assert.Equal(new Uri("https://api.operon.cloud/client-api/"), config.BaseUri);
        Assert.Equal(new Uri("https://auth.operon.cloud/oauth2/token"), config.TokenUri);
        Assert.Equal(TimeSpan.FromSeconds(30), config.HttpTimeout);
        Assert.Equal(TimeSpan.FromSeconds(30), config.TokenLeeway);
        Assert.False(config.DisableSelfSign);
        Assert.Equal("EdDSA", config.SigningAlgorithm);
        Assert.Empty(config.Audience);
        Assert.Null(config.Scope);
        Assert.Equal(TimeSpan.Zero, config.SessionHeartbeatInterval);
        Assert.Equal(TimeSpan.Zero, config.SessionHeartbeatTimeout);
        Assert.Null(config.SessionHeartbeatUri);
    }

    [Fact]
    public void ThrowsWhenMissingCredentialsOrInvalidInputs()
    {
        Assert.Throws<ArgumentException>(() => new OperonConfig(clientSecret: "secret"));
        Assert.Throws<ArgumentException>(() => new OperonConfig(clientId: "client"));
        Assert.Throws<ArgumentException>(() => new OperonConfig());
        Assert.Throws<ArgumentException>(() => new OperonConfig("client", "secret", signingAlgorithm: "RS256"));
        Assert.Throws<ArgumentException>(() =>
            new OperonConfig("client", "secret", sessionHeartbeatInterval: TimeSpan.FromSeconds(-1)));
    }

    [Fact]
    public void AcceptsProviderOnlyConfiguration()
    {
        var provider = new MinimalTokenProvider();

        var config = new OperonConfig(tokenProvider: provider);

        Assert.Same(provider, config.TokenProvider);
        Assert.Null(config.ClientId);
        Assert.Null(config.ClientSecret);
        Assert.Null(config.TokenUri);
        Assert.Null(config.Scope);
        Assert.Empty(config.Audience);
    }

    public static IEnumerable<object?[]> ProviderCredentialSettings()
    {
        yield return new object?[] { "clientId", (Func<ITokenProvider, OperonConfig>)(provider => new OperonConfig(clientId: "client", tokenProvider: provider)) };
        yield return new object?[] { "clientSecret", (Func<ITokenProvider, OperonConfig>)(provider => new OperonConfig(clientSecret: "secret", tokenProvider: provider)) };
        yield return new object?[] { "tokenUri", (Func<ITokenProvider, OperonConfig>)(provider => new OperonConfig(tokenUri: new Uri("https://auth.example.com/token"), tokenProvider: provider)) };
        yield return new object?[] { "scope", (Func<ITokenProvider, OperonConfig>)(provider => new OperonConfig(scope: "transactions:write", tokenProvider: provider)) };
        yield return new object?[] { "audience", (Func<ITokenProvider, OperonConfig>)(provider => new OperonConfig(audience: new[] { "https://api.example.com" }, tokenProvider: provider)) };
    }

    [Theory]
    [MemberData(nameof(ProviderCredentialSettings))]
    public void RejectsProviderCombinedWithCredentialSettings(
        string setting,
        Func<ITokenProvider, OperonConfig> createConfig)
    {
        var error = Assert.Throws<ArgumentException>(() => createConfig(new MinimalTokenProvider()));

        Assert.Contains("Token provider cannot be used with client credential settings", error.Message);
        Assert.Equal("tokenProvider", error.ParamName);
        Assert.False(string.IsNullOrWhiteSpace(setting));
    }

    [Fact]
    public void TrimsAudienceScopeAndHeartbeat()
    {
        var config = new OperonConfig(
            clientId: "client",
            clientSecret: "secret",
            scope: " transactions:write ",
            audience: new[] { " https://example.com " },
            httpTimeout: TimeSpan.FromSeconds(10),
            tokenLeeway: TimeSpan.FromSeconds(5),
            signingAlgorithm: "es256",
            sessionHeartbeatInterval: TimeSpan.FromSeconds(60),
            sessionHeartbeatTimeout: TimeSpan.FromSeconds(5),
            sessionHeartbeatUri: new Uri("https://internal.example.com/custom-heartbeat"));

        Assert.Equal("transactions:write", config.Scope);
        Assert.Single(config.Audience);
        Assert.Equal("https://example.com", config.Audience[0]);
        Assert.Equal(TimeSpan.FromSeconds(10), config.HttpTimeout);
        Assert.Equal(TimeSpan.FromSeconds(5), config.TokenLeeway);
        Assert.Equal("ES256", config.SigningAlgorithm);
        Assert.Equal(TimeSpan.FromSeconds(60), config.SessionHeartbeatInterval);
        Assert.Equal(TimeSpan.FromSeconds(5), config.SessionHeartbeatTimeout);
        Assert.Equal(new Uri("https://internal.example.com/custom-heartbeat"), config.SessionHeartbeatUri);
    }

    private sealed class MinimalTokenProvider : ITokenProvider
    {
        public Task<AccessToken> GetTokenAsync(CancellationToken cancellationToken)
            => Task.FromResult(new AccessToken { Value = "provider-token" });
    }
}
