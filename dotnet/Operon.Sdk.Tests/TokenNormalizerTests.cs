using System;
using System.Text;
using System.Text.Json;
using Operon.Sdk.Auth;
using Operon.Sdk.Errors;
using Operon.Sdk.Models;
using Xunit;

namespace Operon.Sdk.Tests;

public sealed class TokenNormalizerTests
{
    [Fact]
    public void RejectsBlankAccessToken()
    {
        var error = Assert.Throws<OperonSdkException>(() =>
            TokenNormalizer.Normalize(new AccessToken { Value = "   " }));

        Assert.Equal("Token provider returned empty access token", error.Message);
    }

    [Fact]
    public void FallsBackToAllJwtClaimsAndPrefersWorkstreamId()
    {
        var expiresAt = DateTimeOffset.Parse("2030-01-01T00:00:00Z");
        var value = BuildToken(new
        {
            participant_did = " did:jwt:participant ",
            participant_id = " participant-jwt ",
            participant_name = " Participant JWT ",
            workstream_id = " workstream-current ",
            channel_id = " workstream-legacy ",
            workspace_id = " workspace-jwt ",
            customer_id = " customer-jwt ",
            email = " jwt@example.com ",
            name = " JWT User ",
            tenant_ids = new[] { " tenant-a ", "", "tenant-b" },
            roles = new[] { " operator ", " ", "auditor" },
            member_id = " member-jwt ",
            session_id = " session-jwt ",
            org_id = " org-jwt ",
            client_id = " client-jwt ",
            azp = " party-jwt ",
            exp = expiresAt.ToUnixTimeSeconds()
        });

        var normalized = TokenNormalizer.Normalize(new AccessToken { Value = $"  {value}  " });

        Assert.Equal(value, normalized.Value);
        Assert.Equal("did:jwt:participant", normalized.ParticipantDid);
        Assert.Equal("participant-jwt", normalized.ParticipantId);
        Assert.Equal("Participant JWT", normalized.ParticipantName);
        Assert.Equal("workstream-current", normalized.WorkstreamId);
        Assert.Equal("workstream-current", normalized.ChannelId);
        Assert.Equal("workspace-jwt", normalized.WorkspaceId);
        Assert.Equal("customer-jwt", normalized.CustomerId);
        Assert.Equal("jwt@example.com", normalized.Email);
        Assert.Equal("JWT User", normalized.Name);
        Assert.Equal(new[] { "tenant-a", "tenant-b" }, normalized.TenantIds);
        Assert.Equal(new[] { "operator", "auditor" }, normalized.Roles);
        Assert.Equal("member-jwt", normalized.MemberId);
        Assert.Equal("session-jwt", normalized.SessionId);
        Assert.Equal("org-jwt", normalized.OrgId);
        Assert.Equal("client-jwt", normalized.ClientId);
        Assert.Equal("party-jwt", normalized.AuthorizedParty);
        Assert.Equal(expiresAt, normalized.ExpiresAt);
        Assert.Equal(expiresAt.ToUnixTimeSeconds(), normalized.ExpiresAtUnix);
    }

    [Fact]
    public void FallsBackToLegacyChannelClaim()
    {
        var normalized = TokenNormalizer.Normalize(new AccessToken
        {
            Value = BuildToken(new { channel_id = " workstream-legacy " })
        });

        Assert.Equal("workstream-legacy", normalized.WorkstreamId);
        Assert.Equal("workstream-legacy", normalized.ChannelId);
    }

    [Fact]
    public void ExplicitScalarsOverrideJwtAndBlankScalarsFallBack()
    {
        var value = BuildToken(new
        {
            participant_did = "did:jwt:participant",
            participant_id = "participant-jwt",
            participant_name = "JWT Participant",
            workstream_id = "workstream-jwt",
            workspace_id = "workspace-jwt",
            customer_id = "customer-jwt",
            email = "jwt@example.com",
            name = "JWT User",
            member_id = "member-jwt",
            session_id = "session-jwt",
            org_id = "org-jwt",
            client_id = "client-jwt",
            azp = "party-jwt"
        });

        var normalized = TokenNormalizer.Normalize(new AccessToken
        {
            Value = value,
            ParticipantDid = " did:explicit:participant ",
            ParticipantId = " participant-explicit ",
            ParticipantName = " ",
            WorkstreamId = " workstream-explicit ",
            WorkspaceId = " workspace-explicit ",
            CustomerId = " customer-explicit ",
            Email = " explicit@example.com ",
            Name = " Explicit User ",
            MemberId = " member-explicit ",
            SessionId = " session-explicit ",
            OrgId = " org-explicit ",
            ClientId = " client-explicit ",
            AuthorizedParty = " party-explicit "
        });

        Assert.Equal("did:explicit:participant", normalized.ParticipantDid);
        Assert.Equal("participant-explicit", normalized.ParticipantId);
        Assert.Equal("JWT Participant", normalized.ParticipantName);
        Assert.Equal("workstream-explicit", normalized.WorkstreamId);
        Assert.Equal("workspace-explicit", normalized.WorkspaceId);
        Assert.Equal("customer-explicit", normalized.CustomerId);
        Assert.Equal("explicit@example.com", normalized.Email);
        Assert.Equal("Explicit User", normalized.Name);
        Assert.Equal("member-explicit", normalized.MemberId);
        Assert.Equal("session-explicit", normalized.SessionId);
        Assert.Equal("org-explicit", normalized.OrgId);
        Assert.Equal("client-explicit", normalized.ClientId);
        Assert.Equal("party-explicit", normalized.AuthorizedParty);
    }

    [Fact]
    public void ExplicitEmptyCollectionsOverrideJwtCollections()
    {
        var value = BuildToken(new
        {
            tenant_ids = new[] { "tenant-jwt" },
            roles = new[] { "role-jwt" }
        });

        var normalized = TokenNormalizer.Normalize(new AccessToken
        {
            Value = value,
            TenantIds = Array.Empty<string>(),
            Roles = new[] { " operator ", "", " auditor " }
        });

        Assert.Empty(normalized.TenantIds!);
        Assert.Equal(new[] { "operator", "auditor" }, normalized.Roles);
    }

    [Fact]
    public void NullCollectionsFallBackToJwtCollections()
    {
        var value = BuildToken(new
        {
            tenant_ids = new[] { "tenant-jwt" },
            roles = new[] { "role-jwt" }
        });

        var normalized = TokenNormalizer.Normalize(new AccessToken
        {
            Value = value,
            TenantIds = null,
            Roles = null
        });

        Assert.Equal(new[] { "tenant-jwt" }, normalized.TenantIds);
        Assert.Equal(new[] { "role-jwt" }, normalized.Roles);
    }

    [Fact]
    public void AcceptsTrimmedOpaqueBearerWithoutMetadata()
    {
        var normalized = TokenNormalizer.Normalize(new AccessToken { Value = "  opaque-token  " });

        Assert.Equal("opaque-token", normalized.Value);
        Assert.Null(normalized.ParticipantDid);
        Assert.Null(normalized.ExpiresAt);
        Assert.Equal(0, normalized.ExpiresAtUnix);
        Assert.Empty(normalized.TenantIds!);
        Assert.Empty(normalized.Roles!);
    }

    [Fact]
    public void ExplicitDateExpirationOverridesUnixAndJwtExpiration()
    {
        var explicitExpiresAt = DateTimeOffset.Parse("2031-02-03T04:05:06Z");
        var normalized = TokenNormalizer.Normalize(new AccessToken
        {
            Value = BuildToken(new { exp = 1893456000L }),
            ExpiresAt = explicitExpiresAt,
            ExpiresAtUnix = 1924992000L
        });

        Assert.Equal(explicitExpiresAt, normalized.ExpiresAt);
        Assert.Equal(explicitExpiresAt.ToUnixTimeSeconds(), normalized.ExpiresAtUnix);
    }

    [Fact]
    public void ExplicitUnixExpirationFillsDateWhenDateIsAbsent()
    {
        const long explicitExpiresAtUnix = 1924992000L;
        var normalized = TokenNormalizer.Normalize(new AccessToken
        {
            Value = BuildToken(new { exp = 1893456000L }),
            ExpiresAtUnix = explicitExpiresAtUnix
        });

        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(explicitExpiresAtUnix), normalized.ExpiresAt);
        Assert.Equal(explicitExpiresAtUnix, normalized.ExpiresAtUnix);
    }

    [Fact]
    public void IgnoresOutOfRangeJwtExpiration()
    {
        var normalized = TokenNormalizer.Normalize(new AccessToken
        {
            Value = BuildToken(new { exp = 253402300800L })
        });

        Assert.Null(normalized.ExpiresAt);
        Assert.Equal(0, normalized.ExpiresAtUnix);
    }

    private static string BuildToken(object claims)
    {
        var header = Base64Url(JsonSerializer.SerializeToUtf8Bytes(new { alg = "none", typ = "JWT" }));
        var payload = Base64Url(JsonSerializer.SerializeToUtf8Bytes(claims));
        return $"{header}.{payload}.signature";
    }

    private static string Base64Url(byte[] value)
        => Convert.ToBase64String(value).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
