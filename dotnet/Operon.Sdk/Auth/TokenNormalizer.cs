using System;
using System.Collections.Generic;
using Operon.Sdk.Errors;
using Operon.Sdk.Models;

namespace Operon.Sdk.Auth;

/// <summary>
/// Normalizes caller-supplied access tokens and fills absent metadata from JWT claims.
/// </summary>
public static class TokenNormalizer
{
    /// <summary>
    /// Returns a normalized access token using explicit nonblank metadata before JWT claims.
    /// </summary>
    public static AccessToken Normalize(AccessToken token)
    {
        ArgumentNullException.ThrowIfNull(token);

        var value = TrimOrNull(token.Value);
        if (value is null)
        {
            throw new OperonSdkException("Token provider returned empty access token");
        }

        var claims = DecodedClaims.Decode(value);
        var expiresAt = token.ExpiresAt;
        long expiresAtUnix;
        if (expiresAt is { } explicitExpiresAt)
        {
            expiresAtUnix = explicitExpiresAt.ToUnixTimeSeconds();
        }
        else if (token.ExpiresAtUnix > 0)
        {
            expiresAtUnix = token.ExpiresAtUnix;
            expiresAt = DateTimeOffset.FromUnixTimeSeconds(expiresAtUnix);
        }
        else if (TryJwtExpiration(claims.ExpiresAtUnix, out var jwtExpiresAt))
        {
            expiresAtUnix = claims.ExpiresAtUnix;
            expiresAt = jwtExpiresAt;
        }
        else
        {
            expiresAtUnix = 0;
        }

        var workstreamId = Scalar(token.WorkstreamId, claims.WorkstreamId);
        return new AccessToken
        {
            Value = value,
            ExpiresAt = expiresAt,
            ParticipantDid = Scalar(token.ParticipantDid, claims.ParticipantDid),
            ParticipantId = Scalar(token.ParticipantId, claims.ParticipantId),
            ParticipantName = Scalar(token.ParticipantName, claims.ParticipantName),
            WorkstreamId = workstreamId,
            ChannelId = workstreamId,
            WorkspaceId = Scalar(token.WorkspaceId, claims.WorkspaceId),
            CustomerId = Scalar(token.CustomerId, claims.CustomerId),
            Email = Scalar(token.Email, claims.Email),
            Name = Scalar(token.Name, claims.Name),
            TenantIds = Collection(token.TenantIds, claims.TenantIds),
            Roles = Collection(token.Roles, claims.Roles),
            MemberId = Scalar(token.MemberId, claims.MemberId),
            SessionId = Scalar(token.SessionId, claims.SessionId),
            OrgId = Scalar(token.OrgId, claims.OrgId),
            ClientId = Scalar(token.ClientId, claims.ClientId),
            AuthorizedParty = Scalar(token.AuthorizedParty, claims.AuthorizedParty),
            ExpiresAtUnix = expiresAtUnix
        };
    }

    private static string? Scalar(string? explicitValue, string? fallback)
        => TrimOrNull(explicitValue) ?? TrimOrNull(fallback);

    private static string[] Collection(string[]? explicitValues, IReadOnlyList<string> fallback)
        => Sanitize(explicitValues ?? fallback);

    private static string[] Sanitize(IEnumerable<string> values)
    {
        var normalized = new List<string>();
        foreach (var value in values)
        {
            if (TrimOrNull(value) is { } item)
            {
                normalized.Add(item);
            }
        }

        return normalized.ToArray();
    }

    private static bool TryJwtExpiration(long expiresAtUnix, out DateTimeOffset expiresAt)
    {
        if (expiresAtUnix <= 0)
        {
            expiresAt = default;
            return false;
        }

        try
        {
            expiresAt = DateTimeOffset.FromUnixTimeSeconds(expiresAtUnix);
            return true;
        }
        catch (ArgumentOutOfRangeException)
        {
            expiresAt = default;
            return false;
        }
    }

    private static string? TrimOrNull(string? value)
        => string.IsNullOrWhiteSpace(value) ? null : value.Trim();
}
