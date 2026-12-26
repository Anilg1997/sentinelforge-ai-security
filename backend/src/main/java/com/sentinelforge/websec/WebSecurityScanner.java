package com.sentinelforge.websec;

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
 * Passive web security checks against an approved, allowlisted URL.
 * Sends only a small number of GET requests. No attack payloads.
 */
@Service
public class WebSecurityScanner {

    static final String SOURCE = "WEB_SCAN";

    private final OutboundHttpClient http;
    private final FindingRepository findingRepository;
    private final AssetRepository assetRepository;

    public WebSecurityScanner(OutboundHttpClient http, FindingRepository findingRepository,
                              AssetRepository assetRepository) {
        this.http = http;
        this.findingRepository = findingRepository;
        this.assetRepository = assetRepository;
    }

    public Map<String, Object> scan(String projectId, UUID assessmentId, String url) {
        UUID pid = UUID.fromString(projectId);
        UUID assetId = assetRepository.upsertAsset(pid, "URL", url, SOURCE, Map.of());
        HttpResult response = http.get(url, Map.of());
        boolean https = url.toLowerCase().startsWith("https://");
        List<String> checksRun = new ArrayList<>();
        List<String> warnings = new ArrayList<>();
        int created = 0;

        // 1. Security headers
        checksRun.add("security_headers");
        created += checkHeader(pid, assessmentId, assetId, response, url, "Content-Security-Policy",
                "Missing Content-Security-Policy header", "MEDIUM", "5.3",
                "Set a Content-Security-Policy header that restricts script and resource sources.");
        created += checkHeader(pid, assessmentId, assetId, response, url, "X-Content-Type-Options",
                "Missing X-Content-Type-Options header", "LOW", "3.1",
                "Set 'X-Content-Type-Options: nosniff'.");
        if (!response.hasHeader("Content-Security-Policy")
                || !response.headerLower("Content-Security-Policy").contains("frame-ancestors")) {
            created += checkHeader(pid, assessmentId, assetId, response, url, "X-Frame-Options",
                    "Missing clickjacking protection (X-Frame-Options / CSP frame-ancestors)",
                    "MEDIUM", "5.4",
                    "Set 'X-Frame-Options: DENY' or use CSP frame-ancestors.");
        }
        created += checkHeader(pid, assessmentId, assetId, response, url, "Referrer-Policy",
                "Missing Referrer-Policy header", "LOW", "3.1",
                "Set 'Referrer-Policy: strict-origin-when-cross-origin' or stricter.");
        if (https) {
            created += checkHeader(pid, assessmentId, assetId, response, url, "Strict-Transport-Security",
                    "Missing Strict-Transport-Security header", "MEDIUM", "5.3",
                    "Set HSTS with a suitable max-age.");
        }

        // 2. Server banner disclosure
        checksRun.add("server_banner");
        String server = response.header("Server");
        String poweredBy = response.header("X-Powered-By");
        if ((server != null && !server.isBlank()) || (poweredBy != null && !poweredBy.isBlank())) {
            String banner = (server == null ? "" : "Server: " + server + " ")
                    + (poweredBy == null ? "" : "X-Powered-By: " + poweredBy);
            UUID id = findingRepository.insertFinding(pid, assessmentId, assetId,
                    "Server technology disclosure in response headers",
                    "Response headers reveal software details: " + banner.trim(), "LOW", new BigDecimal("3.1"),
                    "Information Disclosure", SOURCE,
                    "Remove or generalize Server and X-Powered-By headers.");
            findingRepository.addEvidence(id, "Response headers", "text/plain", banner.trim(), SOURCE);
            created++;
        }

        // 3. Cookie flags
        checksRun.add("cookie_flags");
        for (String setCookie : response.headerValues("Set-Cookie")) {
            String name = setCookie.split("=", 2)[0].trim();
            String lower = setCookie.toLowerCase();
            if (https && !lower.contains("; secure")) {
                created += cookieFinding(pid, assessmentId, assetId, name, "Secure", "MEDIUM", "5.3");
            }
            if (!lower.contains("; httponly")) {
                created += cookieFinding(pid, assessmentId, assetId, name, "HttpOnly", "MEDIUM", "5.3");
            }
            if (!lower.contains("; samesite")) {
                created += cookieFinding(pid, assessmentId, assetId, name, "SameSite", "LOW", "3.1");
            }
        }

        // 4. CORS policy
        checksRun.add("cors_policy");
        String probeOrigin = "https://sentinelforge-probe.example";
        HttpResult corsResponse = http.get(url, Map.of("Origin", probeOrigin));
        String acao = corsResponse.header("Access-Control-Allow-Origin");
        String acac = corsResponse.header("Access-Control-Allow-Credentials");
        if (acao != null && !acao.isBlank()) {
            boolean reflectsAny = acao.equals("*") || acao.equalsIgnoreCase(probeOrigin);
            boolean credentials = "true".equalsIgnoreCase(acac);
            if (reflectsAny && credentials) {
                UUID id = findingRepository.insertFinding(pid, assessmentId, assetId,
                        "Permissive CORS policy allows any origin with credentials",
                        "The server returned Access-Control-Allow-Origin: " + acao
                                + " together with Access-Control-Allow-Credentials: true.",
                        "HIGH", new BigDecimal("7.5"), "CORS Misconfiguration", SOURCE,
                        "Use a strict allowlist of trusted origins. Never combine wildcard origins with credentials.");
                findingRepository.addEvidence(id, "CORS response headers", "text/plain",
                        "Origin: " + probeOrigin + "\nAccess-Control-Allow-Origin: " + acao
                                + "\nAccess-Control-Allow-Credentials: " + acac, SOURCE);
                created++;
            } else if (reflectsAny) {
                UUID id = findingRepository.insertFinding(pid, assessmentId, assetId,
                        "Permissive CORS policy reflects arbitrary origins",
                        "The server returned Access-Control-Allow-Origin: " + acao + " for an untrusted origin.",
                        "MEDIUM", new BigDecimal("5.3"), "CORS Misconfiguration", SOURCE,
                        "Use a strict allowlist of trusted origins.");
                findingRepository.addEvidence(id, "CORS response headers", "text/plain",
                        "Origin: " + probeOrigin + "\nAccess-Control-Allow-Origin: " + acao, SOURCE);
                created++;
            }
        }

        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("targetUrl", url);
        summary.put("httpStatus", response.status());
        summary.put("checksRun", checksRun);
        summary.put("findingsCreated", created);
        summary.put("warnings", warnings);
        summary.put("scope", "passive checks only: headers, cookies, CORS");
        return summary;
    }

    private int checkHeader(UUID pid, UUID assessmentId, UUID assetId, HttpResult response, String url,
                            String header, String title, String severity, String cvss, String remediation) {
        if (response.hasHeader(header)) {
            return 0;
        }
        findingRepository.insertFinding(pid, assessmentId, assetId, title,
                "The response from " + url + " (HTTP " + response.status() + ") does not include the "
                        + header + " header.",
                severity, new BigDecimal(cvss), "Security Headers", SOURCE, remediation);
        return 1;
    }

    private int cookieFinding(UUID pid, UUID assessmentId, UUID assetId, String cookieName, String flag,
                              String severity, String cvss) {
        String findingTitle = "Cookie '" + cookieName + "' is set without " + flag + " flag";
        String remediation = switch (flag) {
            case "Secure" -> "Set the Secure flag on all session cookies.";
            case "HttpOnly" -> "Set the HttpOnly flag to stop script access to the cookie.";
            default -> "Set the SameSite attribute (Lax or Strict) on the cookie.";
        };
        findingRepository.insertFinding(pid, assessmentId, assetId, findingTitle,
                "A Set-Cookie header for '" + cookieName + "' does not include the " + flag + " attribute.",
                severity, new BigDecimal(cvss), "Cookie Configuration", SOURCE, remediation);
        return 1;
    }
}
