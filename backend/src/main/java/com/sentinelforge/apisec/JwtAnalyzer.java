package com.sentinelforge.apisec;

import com.fasterxml.jackson.core.type.TypeReference;
import com.sentinelforge.common.error.ApiException;
import com.sentinelforge.common.json.Json;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.stereotype.Service;

/**
 * Static analysis of a JWT. Does not verify the signature and does not send the token anywhere.
 * It only reports configuration weaknesses that are visible in the header and payload.
 */
@Service
public class JwtAnalyzer {

    public record Issue(String code, String severity, String title, String remediation) {
    }

    public Map<String, Object> analyze(String token) {
        if (token == null || token.isBlank()) {
            throw ApiException.badRequest("token is required");
        }
        String cleaned = token.trim();
        if (cleaned.regionMatches(true, 0, "Bearer ", 0, 7)) {
            cleaned = cleaned.substring(7).trim();
        }
        String[] parts = cleaned.split("\\.", -1);
        if (parts.length != 3) {
            throw ApiException.badRequest("Not a JWT: expected three dot-separated parts");
        }
        Map<String, Object> header = decodePart(parts[0], "header");
        Map<String, Object> payload = decodePart(parts[1], "payload");

        List<Issue> issues = new ArrayList<>();
        Object alg = header.get("alg");
        if (alg == null || alg.toString().isBlank()) {
            issues.add(new Issue("ALG_MISSING", "CRITICAL", "JWT has no algorithm",
                    "Always specify a strong signature algorithm."));
        } else if ("none".equalsIgnoreCase(alg.toString())) {
            issues.add(new Issue("ALG_NONE", "CRITICAL", "JWT uses alg=none (unsigned token)",
                    "Reject tokens with alg=none on the server. Require a signed algorithm."));
        }

        Object exp = payload.get("exp");
        Object iat = payload.get("iat");
        if (exp == null) {
            issues.add(new Issue("NO_EXPIRY", "HIGH", "JWT has no expiration (exp) claim",
                    "Add a short exp claim and validate it on the server."));
        } else if (exp instanceof Number expNum) {
            long expEpoch = expNum.longValue();
            if (expEpoch < Instant.now().getEpochSecond()) {
                issues.add(new Issue("EXPIRED", "INFO", "JWT is expired",
                        "Issue a new token. Expired tokens should be rejected by the server."));
            }
            if (iat instanceof Number iatNum) {
                long lifetime = expEpoch - iatNum.longValue();
                if (lifetime > 86_400) {
                    issues.add(new Issue("LONG_LIFETIME", "MEDIUM", "JWT lifetime exceeds 24 hours",
                            "Shorten the token lifetime and use refresh tokens where needed."));
                }
            }
        }
        if (payload.get("sub") == null || payload.get("sub").toString().isBlank()) {
            issues.add(new Issue("NO_SUBJECT", "LOW", "JWT has no subject (sub) claim",
                    "Identify the token owner with the sub claim."));
        }
        if ("HS256".equalsIgnoreCase(String.valueOf(alg))) {
            issues.add(new Issue("SYMMETRIC_ALG", "INFO", "JWT uses a symmetric algorithm (HS256)",
                    "Use asymmetric signing (RS256/ES256) when multiple services must verify tokens. "
                            + "Symmetric keys are acceptable for a single issuer/verifier."));
        }

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("header", header);
        result.put("payload", payload);
        result.put("issues", issues);
        result.put("signatureVerified", false);
        result.put("note", "Static analysis only. Signature and key strength were not verified.");
        return result;
    }

    private static Map<String, Object> decodePart(String part, String label) {
        try {
            byte[] decoded = Base64.getUrlDecoder().decode(part);
            return Json.read(new String(decoded, StandardCharsets.UTF_8), new TypeReference<Map<String, Object>>() {
            });
        } catch (Exception e) {
            throw ApiException.badRequest("JWT " + label + " is not valid base64url JSON");
        }
    }
}
