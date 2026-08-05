package cloud.operon.sdk.auth;

import cloud.operon.sdk.OperonException;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/**
 * Normalizes caller-supplied tokens and fills absent metadata from JWT claims.
 */
public final class TokenNormalizer {

    private TokenNormalizer() {
    }

    public static Token normalize(Token input) throws OperonException {
        if (input == null) {
            throw new OperonException("token is required");
        }

        String accessToken = trimToNull(input.getAccessToken());
        if (accessToken == null) {
            throw new OperonException("access token is required");
        }

        DecodedClaims claims = DecodedClaims.decode(accessToken);
        Instant expiry;
        long expiresAtUnix;
        if (input.getExpiry() != null) {
            expiry = input.getExpiry();
            expiresAtUnix = expiry.getEpochSecond();
        } else if (input.getExpiresAtUnix() > 0) {
            expiresAtUnix = input.getExpiresAtUnix();
            expiry = Instant.ofEpochSecond(expiresAtUnix);
        } else if (claims.expiresAtUnix() > 0) {
            expiresAtUnix = claims.expiresAtUnix();
            expiry = Instant.ofEpochSecond(expiresAtUnix);
        } else {
            expiresAtUnix = 0L;
            expiry = null;
        }

        return new Token(
            accessToken,
            scalar(input.getParticipantDid(), claims.participantDid()),
            scalar(input.getParticipantName(), claims.participantName()),
            scalar(input.getWorkstreamId(), claims.workstreamId()),
            scalar(input.getCustomerId(), claims.customerId()),
            scalar(input.getWorkspaceId(), claims.workspaceId()),
            scalar(input.getEmail(), claims.email()),
            scalar(input.getName(), claims.name()),
            collection(input.getTenantIds(), claims.tenantIds()),
            collection(input.getRoles(), claims.roles()),
            scalar(input.getMemberId(), claims.memberId()),
            scalar(input.getSessionId(), claims.sessionId()),
            scalar(input.getOrgId(), claims.orgId()),
            scalar(input.getParticipantId(), claims.participantId()),
            scalar(input.getClientId(), claims.clientId()),
            scalar(input.getAuthorizedParty(), claims.authorizedParty()),
            expiresAtUnix,
            expiry
        );
    }

    private static String scalar(String explicit, String fallback) {
        String normalized = trimToNull(explicit);
        return normalized == null ? trimToNull(fallback) : normalized;
    }

    private static List<String> collection(List<String> explicit, List<String> fallback) {
        return sanitize(explicit == null ? fallback : explicit);
    }

    private static List<String> sanitize(List<String> values) {
        if (values == null || values.isEmpty()) {
            return List.of();
        }
        List<String> normalized = new ArrayList<>();
        for (String value : values) {
            String trimmed = trimToNull(value);
            if (trimmed != null) {
                normalized.add(trimmed);
            }
        }
        return List.copyOf(normalized);
    }

    private static String trimToNull(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }
}
