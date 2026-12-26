package com.sentinelforge.apisec;

import com.sentinelforge.asset.AssetRepository;
import com.sentinelforge.common.http.HttpResult;
import com.sentinelforge.common.http.OutboundHttpClient;
import com.sentinelforge.findings.FindingRepository;
import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.stereotype.Service;

/**
 * API security checks against an approved, allowlisted API URL.
 * Checks: transport headers, CORS, server banner, GraphQL introspection,
 * and imported OpenAPI operations that declare no authentication.
 */
@Service
public class ApiSecurityScanner {

    static final String SOURCE = "API_SCAN";
    private static final String INTROSPECTION_QUERY = "{\"query\":\"{__schema{queryType{name}}}\"}";

    private final OutboundHttpClient http;
    private final FindingRepository findingRepository;
    private final AssetRepository assetRepository;

    public ApiSecurityScanner(OutboundHttpClient http, FindingRepository findingRepository,
                              AssetRepository assetRepository) {
        this.http = http;
        this.findingRepository = findingRepository;
        this.assetRepository = assetRepository;
    }

    public Map<String, Object> scan(String projectId, UUID assessmentId, String url) {
        UUID pid = UUID.fromString(projectId);
        UUID assetId = assetRepository.upsertAsset(pid, "API", url, SOURCE, Map.of());
        HttpResult response = http.get(url, Map.of());
        boolean https = url.toLowerCase().startsWith("https://");
        List<String> checksRun = new ArrayList<>();
        List<String> warnings = new ArrayList<>();
        int created = 0;

        checksRun.add("transport_headers");
        if (https && !response.hasHeader("Strict-Transport-Security")) {
            findingRepository.insertFinding(pid, assessmentId, assetId,
                    "Missing Strict-Transport-Security header", "The API response over HTTPS does not include HSTS.",
                    "MEDIUM", new BigDecimal("5.3"), "Security Headers", SOURCE,
                    "Set HSTS with a suitable max-age.");
            created++;
        }
        String server = response.header("Server");
        if (server != null && !server.isBlank()) {
            findingRepository.insertFinding(pid, assessmentId, assetId,
                    "Server technology disclosure in response headers",
                    "The API reveals software details: Server: " + server, "LOW", new BigDecimal("3.1"),
                    "Information Disclosure", SOURCE, "Remove or generalize the Server header.");
            created++;
        }

        checksRun.add("cors_policy");
        String probeOrigin = "https://sentinelforge-probe.example";
        HttpResult corsResponse = http.get(url, Map.of("Origin", probeOrigin));
        String acao = corsResponse.header("Access-Control-Allow-Origin");
        String acac = corsResponse.header("Access-Control-Allow-Credentials");
        if (acao != null && (acao.equals("*") || acao.equalsIgnoreCase(probeOrigin))) {
            boolean credentials = "true".equalsIgnoreCase(acac);
            UUID id = findingRepository.insertFinding(pid, assessmentId, assetId,
                    credentials ? "Permissive CORS policy allows any origin with credentials"
                            : "Permissive CORS policy reflects arbitrary origins",
                    "Access-Control-Allow-Origin: " + acao
                            + (credentials ? " with Access-Control-Allow-Credentials: true" : ""),
                    credentials ? "HIGH" : "MEDIUM", new BigDecimal(credentials ? "7.5" : "5.3"),
                    "CORS Misconfiguration", SOURCE, "Use a strict allowlist of trusted origins.");
            findingRepository.addEvidence(id, "CORS response headers", "text/plain",
                    "Origin: " + probeOrigin + "\nAccess-Control-Allow-Origin: " + acao
                            + (acac == null ? "" : "\nAccess-Control-Allow-Credentials: " + acac), SOURCE);
            created++;
        }

        // GraphQL introspection (only for GraphQL-looking endpoints)
        boolean graphqlChecked = false;
        String lowerUrl = url.toLowerCase();
        if (lowerUrl.contains("graphql")) {
            checksRun.add("graphql_introspection");
            graphqlChecked = true;
            try {
                HttpResult gql = http.postJson(url, INTROSPECTION_QUERY, Map.of());
                if (gql.status() == 200 && gql.body() != null && gql.body().contains("__schema")) {
                    if (!findingRepository.existsByTitle(pid, "GraphQL introspection is enabled", SOURCE)) {
                        UUID id = findingRepository.insertFinding(pid, assessmentId, assetId,
                                "GraphQL introspection is enabled",
                                "The GraphQL endpoint answered a schema introspection query with type information.",
                                "HIGH", new BigDecimal("7.5"), "GraphQL Security", SOURCE,
                                "Disable introspection in production, or restrict it to trusted internal callers.");
                        findingRepository.addEvidence(id, "Introspection response", "text/plain",
                                truncate(gql.body()), SOURCE);
                        created++;
                    }
                }
            } catch (Exception e) {
                warnings.add("GraphQL introspection check failed: " + e.getMessage());
            }
        }

        // OpenAPI operations without authentication
        checksRun.add("openapi_auth_coverage");
        List<Map<String, Object>> endpoints = assetRepository.listEndpoints(projectId);
        List<String> unauthenticated = endpoints.stream()
                .filter(e -> Boolean.FALSE.equals(e.get("authRequired")))
                .map(e -> e.get("method") + " " + e.get("path"))
                .toList();
        if (!unauthenticated.isEmpty()
                && !findingRepository.existsByTitle(pid, "API operations declared without authentication", SOURCE)) {
            String list = String.join("\n", unauthenticated.stream().limit(50).toList());
            UUID id = findingRepository.insertFinding(pid, assessmentId, assetId,
                    "API operations declared without authentication",
                    unauthenticated.size() + " operation(s) in the imported OpenAPI specification declare no "
                            + "security requirement. This is a design review signal, not proof of a live vulnerability.",
                    "MEDIUM", new BigDecimal("5.3"), "API Authentication (OWASP API2/API5)", SOURCE,
                    "Apply a security scheme globally or per operation. Require authentication on all non-public APIs.");
            findingRepository.addEvidence(id, "Operations without security", "text/plain", list, SOURCE);
            created++;
        }

        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("targetUrl", url);
        summary.put("httpStatus", response.status());
        summary.put("checksRun", checksRun);
        summary.put("graphqlChecked", graphqlChecked);
        summary.put("endpointsReviewed", endpoints.size());
        summary.put("endpointsWithoutAuth", unauthenticated.size());
        summary.put("findingsCreated", created);
        summary.put("warnings", warnings);
        return summary;
    }

    private static String truncate(String text) {
        return text.length() <= 8000 ? text : text.substring(0, 8000);
    }
}
