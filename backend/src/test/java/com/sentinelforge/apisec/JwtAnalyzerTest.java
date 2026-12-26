package com.sentinelforge.apisec;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.sentinelforge.common.error.ApiException;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class JwtAnalyzerTest {

    private final JwtAnalyzer analyzer = new JwtAnalyzer();

    private static String part(String json) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(json.getBytes(StandardCharsets.UTF_8));
    }

    @SuppressWarnings("unchecked")
    private static List<JwtAnalyzer.Issue> issues(Map<String, Object> result) {
        return (List<JwtAnalyzer.Issue>) result.get("issues");
    }

    @Test
    void flagsAlgNoneAndMissingExpiry() {
        String token = part("{\"alg\":\"none\",\"typ\":\"JWT\"}") + "."
                + part("{\"sub\":\"user1\",\"role\":\"admin\"}") + ".x";
        Map<String, Object> result = analyzer.analyze("Bearer " + token);
        assertThat(issues(result)).extracting(JwtAnalyzer.Issue::code).contains("ALG_NONE", "NO_EXPIRY");
        assertThat(result.get("signatureVerified")).isEqualTo(false);
    }

    @Test
    void flagsLongLifetime() {
        long now = System.currentTimeMillis() / 1000;
        String token = part("{\"alg\":\"HS256\"}") + "."
                + part("{\"sub\":\"user1\",\"iat\":" + now + ",\"exp\":" + (now + 172_800) + "}") + ".sig";
        Map<String, Object> result = analyzer.analyze(token);
        assertThat(issues(result)).extracting(JwtAnalyzer.Issue::code).contains("LONG_LIFETIME");
    }

    @Test
    void acceptsWellFormedShortLivedTokenWithoutProblems() {
        long now = System.currentTimeMillis() / 1000;
        String token = part("{\"alg\":\"RS256\"}") + "."
                + part("{\"sub\":\"user1\",\"iat\":" + now + ",\"exp\":" + (now + 3600) + "}") + ".sig";
        Map<String, Object> result = analyzer.analyze(token);
        assertThat(issues(result)).isEmpty();
    }

    @Test
    void rejectsMalformedToken() {
        assertThatThrownBy(() -> analyzer.analyze("not-a-jwt")).isInstanceOf(ApiException.class);
    }
}
