package cloud.operon.sdk.internal;

import cloud.operon.sdk.OperonApiException;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertEquals;

class ApiErrorDecoderTest {

    @Test
    void fallsBackToSingularDetail() throws Exception {
        OperonApiException error = ApiErrorDecoder.decode(
            400,
            "{\"code\":\"invalid\",\"detail\":{\"field\":\"state\"}}"
                .getBytes(StandardCharsets.UTF_8)
        );

        assertEquals("state", error.getDetails().path("field").asText());
    }

    @Test
    void decodesInvalidJsonFallbackAsUtf8() throws Exception {
        String raw = "<\u00e9chec>";

        OperonApiException error = ApiErrorDecoder.decode(
            502,
            raw.getBytes(StandardCharsets.UTF_8)
        );

        assertEquals(raw, error.getMessage());
    }
}
