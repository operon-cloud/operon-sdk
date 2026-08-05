package cloud.operon.sdk.auth;

import cloud.operon.sdk.OperonException;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

class TokenNormalizerTest {

    @Test
    void rejectsBlankAccessToken() {
        Token input = token("   ", null, null, null, null, null, null, null, null, null);

        OperonException error = assertThrows(OperonException.class, () -> TokenNormalizer.normalize(input));

        assertEquals("access token is required", error.getMessage());
    }

    @Test
    void fallsBackToJwtClaimsAndPrefersWorkstreamId() throws Exception {
        Instant expiry = Instant.parse("2030-01-01T00:00:00Z");
        String accessToken = jwt("""
            {
              "participant_did":"did:jwt:participant",
              "participant_id":"participant-jwt",
              "participant_name":"Participant JWT",
              "workstream_id":"workstream-current",
              "channel_id":"workstream-legacy",
              "workspace_id":"workspace-jwt",
              "customer_id":"customer-jwt",
              "email":"jwt@example.com",
              "name":"JWT User",
              "tenant_ids":[" tenant-a ","", "tenant-b"],
              "roles":[" operator ","", "auditor"],
              "member_id":"member-jwt",
              "session_id":"session-jwt",
              "org_id":"org-jwt",
              "client_id":"client-jwt",
              "azp":"party-jwt",
              "exp":%d
            }
            """.formatted(expiry.getEpochSecond()));

        Token normalized = TokenNormalizer.normalize(
            token("  " + accessToken + "  ", null, null, null, null, null, null, null, null, null)
        );

        assertEquals(accessToken, normalized.getAccessToken());
        assertEquals("did:jwt:participant", normalized.getParticipantDid());
        assertEquals("participant-jwt", normalized.getParticipantId());
        assertEquals("Participant JWT", normalized.getParticipantName());
        assertEquals("workstream-current", normalized.getWorkstreamId());
        assertEquals("workspace-jwt", normalized.getWorkspaceId());
        assertEquals("customer-jwt", normalized.getCustomerId());
        assertEquals("jwt@example.com", normalized.getEmail());
        assertEquals("JWT User", normalized.getName());
        assertEquals(List.of("tenant-a", "tenant-b"), normalized.getTenantIds());
        assertEquals(List.of("operator", "auditor"), normalized.getRoles());
        assertEquals("member-jwt", normalized.getMemberId());
        assertEquals("session-jwt", normalized.getSessionId());
        assertEquals("org-jwt", normalized.getOrgId());
        assertEquals("client-jwt", normalized.getClientId());
        assertEquals("party-jwt", normalized.getAuthorizedParty());
        assertEquals(expiry, normalized.getExpiry());
    }

    @Test
    void fallsBackToLegacyChannelId() throws Exception {
        Token normalized = TokenNormalizer.normalize(
            token(jwt("{\"channel_id\":\"workstream-legacy\"}"), null, null, null, null, null, null, null, null, null)
        );

        assertEquals("workstream-legacy", normalized.getWorkstreamId());
    }

    @Test
    void explicitScalarsAndExpiryOverrideJwtWhileBlankScalarsFallBack() throws Exception {
        Instant explicitExpiry = Instant.parse("2031-02-03T04:05:06Z");
        String accessToken = jwt("""
            {
              "participant_did":"did:jwt:participant",
              "participant_name":"JWT Name",
              "workstream_id":"workstream-jwt",
              "email":"jwt@example.com",
              "exp":1893456000
            }
            """);

        Token normalized = TokenNormalizer.normalize(token(
            accessToken,
            "  did:explicit:participant  ",
            "  ",
            " workstream-explicit ",
            " explicit@example.com ",
            null,
            null,
            explicitExpiry,
            null,
            null
        ));

        assertEquals("did:explicit:participant", normalized.getParticipantDid());
        assertEquals("JWT Name", normalized.getParticipantName());
        assertEquals("workstream-explicit", normalized.getWorkstreamId());
        assertEquals("explicit@example.com", normalized.getEmail());
        assertEquals(explicitExpiry, normalized.getExpiry());
    }

    @Test
    void explicitEmptyCollectionsOverrideJwtCollections() throws Exception {
        String accessToken = jwt("{\"tenant_ids\":[\"tenant-jwt\"],\"roles\":[\"role-jwt\"]}");

        Token normalized = TokenNormalizer.normalize(token(
            accessToken,
            null,
            null,
            null,
            null,
            List.of(),
            List.of(" operator ", "", " auditor "),
            null,
            null,
            null
        ));

        assertEquals(List.of(), normalized.getTenantIds());
        assertEquals(List.of("operator", "auditor"), normalized.getRoles());
    }

    @Test
    void absentCollectionsFallBackToJwtCollections() throws Exception {
        String accessToken = jwt("{\"tenant_ids\":[\"tenant-jwt\"],\"roles\":[\"role-jwt\"]}");

        Token normalized = TokenNormalizer.normalize(
            token(accessToken, null, null, null, null, null, null, null, null, null)
        );

        assertEquals(List.of("tenant-jwt"), normalized.getTenantIds());
        assertEquals(List.of("role-jwt"), normalized.getRoles());
    }

    @Test
    void acceptsTrimmedOpaqueTokenWithoutMetadata() throws Exception {
        Token normalized = TokenNormalizer.normalize(
            token("  opaque-token  ", null, null, null, null, null, null, null, null, null)
        );

        assertEquals("opaque-token", normalized.getAccessToken());
        assertNull(normalized.getParticipantDid());
        assertNull(normalized.getExpiry());
        assertEquals(List.of(), normalized.getTenantIds());
        assertEquals(List.of(), normalized.getRoles());
    }

    @Test
    void explicitInstantDeterminesBothExpirationRepresentations() throws Exception {
        Instant explicitExpiry = Instant.parse("2031-02-03T04:05:06Z");
        Token normalized = TokenNormalizer.normalize(expirationToken(
            jwt("{\"exp\":1893456000}"),
            1924992000L,
            explicitExpiry
        ));

        assertEquals(explicitExpiry, normalized.getExpiry());
        assertEquals(explicitExpiry.getEpochSecond(), normalized.getExpiresAtUnix());
    }

    @Test
    void explicitUnixExpirationDeterminesInstantWhenExplicitInstantIsAbsent() throws Exception {
        long explicitExpiresAtUnix = 1924992000L;
        Token normalized = TokenNormalizer.normalize(expirationToken(
            jwt("{\"exp\":1893456000}"),
            explicitExpiresAtUnix,
            null
        ));

        assertEquals(Instant.ofEpochSecond(explicitExpiresAtUnix), normalized.getExpiry());
        assertEquals(explicitExpiresAtUnix, normalized.getExpiresAtUnix());
    }

    @Test
    void jwtExpirationFillsBothRepresentationsWhenExplicitValuesAreAbsent() throws Exception {
        long jwtExpiresAtUnix = 1893456000L;
        Token normalized = TokenNormalizer.normalize(expirationToken(
            jwt("{\"exp\":" + jwtExpiresAtUnix + "}"),
            0L,
            null
        ));

        assertEquals(Instant.ofEpochSecond(jwtExpiresAtUnix), normalized.getExpiry());
        assertEquals(jwtExpiresAtUnix, normalized.getExpiresAtUnix());
    }

    private static Token token(
        String accessToken,
        String participantDid,
        String participantName,
        String workstreamId,
        String email,
        List<String> tenantIds,
        List<String> roles,
        Instant expiry,
        String participantId,
        String name
    ) {
        return new Token(
            accessToken,
            participantDid,
            participantName,
            workstreamId,
            null,
            null,
            email,
            name,
            tenantIds,
            roles,
            null,
            null,
            null,
            participantId,
            null,
            null,
            0L,
            expiry
        );
    }

    private static String jwt(String payloadJson) {
        String header = Base64.getUrlEncoder().withoutPadding()
            .encodeToString("{\"alg\":\"none\"}".getBytes(StandardCharsets.UTF_8));
        String payload = Base64.getUrlEncoder().withoutPadding()
            .encodeToString(payloadJson.getBytes(StandardCharsets.UTF_8));
        return header + '.' + payload + "._";
    }

    private static Token expirationToken(String accessToken, long expiresAtUnix, Instant expiry) {
        return new Token(
            accessToken,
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
            null,
            null,
            null,
            expiresAtUnix,
            expiry
        );
    }
}
