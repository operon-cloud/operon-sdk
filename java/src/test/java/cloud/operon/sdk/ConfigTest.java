package cloud.operon.sdk;

import cloud.operon.sdk.auth.Token;
import cloud.operon.sdk.auth.TokenProvider;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

class ConfigTest {

    private static final TokenProvider PROVIDER = () -> new Token(
        "opaque-token",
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
        0L,
        null
    );

    @Test
    void appliesDefaultsForOptionalFields() {
        Config config = Config.builder()
            .clientId("id")
            .clientSecret("secret")
            .build();

        assertEquals(Config.DEFAULT_BASE_URL, config.getBaseUrl());
        assertEquals(Config.DEFAULT_TOKEN_URL, config.getTokenUrl());
        assertEquals(Config.DEFAULT_HTTP_TIMEOUT, config.getHttpTimeout());
        assertEquals(Config.DEFAULT_TOKEN_LEEWAY, config.getTokenLeeway());
        assertEquals(Config.DEFAULT_SIGNING_ALGORITHM, config.getSigningAlgorithm());
        assertNotNull(config.getHttpClient());
        assertEquals(Duration.ZERO, config.getSessionHeartbeatInterval());
        assertEquals(Duration.ZERO, config.getSessionHeartbeatTimeout());
        assertEquals("", config.getSessionHeartbeatUrl());
    }

    @Test
    void acceptsProviderOnlyConfigurationWithoutCredentialDefaults() {
        Config config = Config.builder()
            .tokenProvider(PROVIDER)
            .build();

        assertSame(PROVIDER, config.getTokenProvider());
        assertNull(config.getTokenUrl());
        assertNull(config.getClientId());
        assertNull(config.getClientSecret());
        assertEquals(List.of(), config.getAudience());
    }

    @Test
    void acceptsCompleteClientCredentialsConfiguration() {
        Config config = Config.builder()
            .clientId("id")
            .clientSecret("secret")
            .build();

        assertNull(config.getTokenProvider());
        assertEquals(Config.DEFAULT_TOKEN_URL, config.getTokenUrl());
    }

    @Test
    void rejectsConfigurationWithoutAuthentication() {
        assertThrows(IllegalArgumentException.class, () -> Config.builder().build());
    }

    @Test
    void rejectsProviderMixedWithAnyCredentialSetting() {
        assertThrows(IllegalArgumentException.class, () -> Config.builder()
            .tokenProvider(PROVIDER)
            .clientId("id")
            .build());
        assertThrows(IllegalArgumentException.class, () -> Config.builder()
            .tokenProvider(PROVIDER)
            .clientSecret("secret")
            .build());
        assertThrows(IllegalArgumentException.class, () -> Config.builder()
            .tokenProvider(PROVIDER)
            .tokenUrl("https://auth.example.com/token")
            .build());
        assertThrows(IllegalArgumentException.class, () -> Config.builder()
            .tokenProvider(PROVIDER)
            .scope("transactions:write")
            .build());
        assertThrows(IllegalArgumentException.class, () -> Config.builder()
            .tokenProvider(PROVIDER)
            .audience(List.of("client-api"))
            .build());
        assertThrows(IllegalArgumentException.class, () -> Config.builder()
            .tokenProvider(PROVIDER)
            .audience(List.of(""))
            .build());
    }

    @Test
    void rejectsUnsupportedSigningAlgorithm() {
        assertThrows(IllegalArgumentException.class, () -> Config.builder()
            .clientId("id")
            .clientSecret("secret")
            .signingAlgorithm("rsa")
            .build());
    }

    @Test
    void rejectsNegativeHeartbeatInterval() {
        assertThrows(IllegalArgumentException.class, () -> Config.builder()
            .clientId("id")
            .clientSecret("secret")
            .sessionHeartbeatInterval(Duration.ofSeconds(-1))
            .build());
    }

    @Test
    void appliesHeartbeatDefaultsWhenEnabled() {
        Config config = Config.builder()
            .clientId("id")
            .clientSecret("secret")
            .baseUrl("https://example.com/client-api/")
            .sessionHeartbeatInterval(Duration.ofSeconds(60))
            .build();

        assertEquals(Duration.ofSeconds(60), config.getSessionHeartbeatInterval());
        assertEquals(Duration.ofSeconds(10), config.getSessionHeartbeatTimeout());
        assertEquals("https://example.com/client-api/v1/session/heartbeat", config.getSessionHeartbeatUrl());
    }
}
