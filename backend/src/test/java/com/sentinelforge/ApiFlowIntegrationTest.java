package com.sentinelforge;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sentinelforge.common.error.ApiException;
import com.sentinelforge.scope.ScopeGuard;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.UUID;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class ApiFlowIntegrationTest {

    private static final String ADMIN_PASSWORD = "SentinelTestAdmin!123";

    @Autowired
    private MockMvc mvc;
    @Autowired
    private ObjectMapper mapper;
    @Autowired
    private ScopeGuard scopeGuard;

    private HttpServer server;
    private int port;
    private String adminToken;
    private String analystToken;
    private String viewerToken;

    @BeforeAll
    void startFixtureServer() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            byte[] response;
            String path = exchange.getRequestURI().getPath();
            String method = exchange.getRequestMethod();
            if (path.startsWith("/graphql") && "POST".equals(method)) {
                response = "{\"data\":{\"__schema\":{\"queryType\":{\"name\":\"Query\"}}}}"
                        .getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().add("Content-Type", "application/json");
            } else {
                response = "<html><head><title>Test Lab</title></head><body>hello</body></html>"
                        .getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().add("Content-Type", "text/html");
            }
            exchange.getResponseHeaders().add("Server", "SentinelForgeTestLab/1.0");
            exchange.getResponseHeaders().add("Set-Cookie", "SESSION=abc123; Path=/");
            String origin = exchange.getRequestHeaders().getFirst("Origin");
            if (origin != null) {
                exchange.getResponseHeaders().add("Access-Control-Allow-Origin", origin);
                exchange.getResponseHeaders().add("Access-Control-Allow-Credentials", "true");
            }
            exchange.sendResponseHeaders(200, response.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(response);
            }
        });
        server.start();
        port = server.getAddress().getPort();
        ensureUsers();
    }

    @AfterAll
    void stopFixtureServer() {
        server.stop(0);
    }

    private void ensureUsers() throws Exception {
        adminToken = login("admin", ADMIN_PASSWORD);
        analystToken = ensureUser("analyst1", "AnalystPass!12345", "ANALYST");
        viewerToken = ensureUser("viewer1", "ViewerPass!123456", "VIEWER");
    }

    private String ensureUser(String username, String password, String role) throws Exception {
        MvcResult result = mvc.perform(post("/api/v1/auth/users")
                .header("Authorization", "Bearer " + adminToken)
                .contentType(MediaType.APPLICATION_JSON)
                .content(mapper.writeValueAsString(
                        java.util.Map.of("username", username, "password", password, "role", role)))).andReturn();
        return login(username, password);
    }

    private String login(String username, String password) throws Exception {
        MvcResult result = mvc.perform(post("/api/v1/auth/login")
                .contentType(MediaType.APPLICATION_JSON)
                .content(mapper.writeValueAsString(
                        java.util.Map.of("username", username, "password", password)))).andReturn();
        assertThat(result.getResponse().getStatus()).as(result.getResponse().getContentAsString()).isEqualTo(200);
        return json(result).get("token").asText();
    }

    private JsonNode json(MvcResult result) throws Exception {
        return mapper.readTree(result.getResponse().getContentAsString(StandardCharsets.UTF_8));
    }

    private MvcResult postJson(String token, String path, Object body) throws Exception {
        var request = post(path).contentType(MediaType.APPLICATION_JSON);
        if (token != null) {
            request = request.header("Authorization", "Bearer " + token);
        }
        if (body instanceof String s) {
            request = request.content(s);
        } else {
            request = request.content(mapper.writeValueAsString(body));
        }
        return mvc.perform(request).andReturn();
    }

    private MvcResult getPath(String token, String path) throws Exception {
        var request = get(path);
        if (token != null) {
            request = request.header("Authorization", "Bearer " + token);
        }
        return mvc.perform(request).andReturn();
    }

    private String createProject(String name) throws Exception {
        MvcResult result = postJson(analystToken, "/api/v1/projects",
                java.util.Map.of("name", name, "description", "Test project"));
        assertThat(result.getResponse().getStatus()).as(result.getResponse().getContentAsString()).isEqualTo(200);
        return json(result).get("id").asText();
    }

    private String addTarget(String projectId, String type, String value) throws Exception {
        MvcResult result = postJson(analystToken, "/api/v1/projects/" + projectId + "/targets",
                java.util.Map.of("type", type, "value", value));
        assertThat(result.getResponse().getStatus()).as(result.getResponse().getContentAsString()).isEqualTo(200);
        return json(result).get("id").asText();
    }

    private String requestAndApprove(String type, String projectId, String targetId) throws Exception {
        MvcResult requested = postJson(analystToken, "/api/v1/projects/" + projectId + "/assessments",
                java.util.Map.of("type", type, "targetId", targetId));
        assertThat(requested.getResponse().getStatus()).isEqualTo(200);
        String id = json(requested).get("id").asText();
        MvcResult approved = postJson(adminToken, "/api/v1/assessments/" + id + "/approve", java.util.Map.of());
        assertThat(approved.getResponse().getStatus()).as(approved.getResponse().getContentAsString()).isEqualTo(200);
        return id;
    }

    @Test
    void unauthenticatedRequestsAreRejected() throws Exception {
        assertThat(mvc.perform(get("/api/v1/projects")).andReturn().getResponse().getStatus()).isEqualTo(401);
        assertThat(mvc.perform(get("/actuator/health")).andReturn().getResponse().getStatus()).isEqualTo(200);
    }

    @Test
    void roleBasedAccessIsEnforced() throws Exception {
        assertThat(postJson(viewerToken, "/api/v1/projects", java.util.Map.of("name", "Nope"))
                .getResponse().getStatus()).isEqualTo(403);
        assertThat(getPath(analystToken, "/api/v1/auth/users").getResponse().getStatus()).isEqualTo(403);
        assertThat(getPath(adminToken, "/api/v1/auth/users").getResponse().getStatus()).isEqualTo(200);
        String projectId = createProject("RBAC project");
        assertThat(getPath(viewerToken, "/api/v1/projects/" + projectId).getResponse().getStatus()).isEqualTo(200);
        MvcResult badLogin = postJson(null, "/api/v1/auth/login",
                java.util.Map.of("username", "admin", "password", "wrong-password-123"));
        assertThat(badLogin.getResponse().getStatus()).isEqualTo(401);
    }

    @Test
    void scopeGuardBlocksUnlistedAndExternalTargets() throws Exception {
        String projectId = createProject("Scope project");
        assertThatThrownBy(() -> scopeGuard.assertUrlInScope(projectId, "http://127.0.0.1:" + port + "/"))
                .isInstanceOf(ApiException.class);
        assertThatThrownBy(() -> scopeGuard.assertUrlInScope(projectId, "http://example.com/"))
                .isInstanceOf(ApiException.class);
        addTarget(projectId, "URL", "http://127.0.0.1:" + port);
        scopeGuard.assertUrlInScope(projectId, "http://127.0.0.1:" + port + "/anything");
        assertThatThrownBy(() -> scopeGuard.assertUrlInScope(projectId, "http://127.0.0.1:" + (port + 1) + "/"))
                .isInstanceOf(ApiException.class);
        // External target added to the allowlist is still blocked while allow-external=false.
        addTarget(projectId, "DOMAIN", "example.com");
        assertThatThrownBy(() -> scopeGuard.assertUrlInScope(projectId, "http://example.com/"))
                .isInstanceOf(ApiException.class);
        // Invalid targets are rejected at registration.
        MvcResult invalid = postJson(analystToken, "/api/v1/projects/" + projectId + "/targets",
                java.util.Map.of("type", "URL", "value", "ftp://127.0.0.1/file"));
        assertThat(invalid.getResponse().getStatus()).isEqualTo(400);
    }

    @Test
    void webAssessmentNeedsApprovalAndFindsHeaderCookieAndCorsIssues() throws Exception {
        String projectId = createProject("Web assessment project");
        String targetId = addTarget(projectId, "URL", "http://127.0.0.1:" + port);
        MvcResult requested = postJson(analystToken, "/api/v1/projects/" + projectId + "/assessments",
                java.util.Map.of("type", "WEB", "targetId", targetId));
        assertThat(requested.getResponse().getStatus()).isEqualTo(200);
        String assessmentId = json(requested).get("id").asText();
        assertThat(json(requested).get("status").asText()).isEqualTo("PENDING_APPROVAL");

        // Analyst cannot run before approval, and cannot approve.
        assertThat(postJson(analystToken, "/api/v1/assessments/" + assessmentId + "/run", java.util.Map.of())
                .getResponse().getStatus()).isEqualTo(409);
        assertThat(postJson(analystToken, "/api/v1/assessments/" + assessmentId + "/approve", java.util.Map.of())
                .getResponse().getStatus()).isEqualTo(403);

        // Admin approves.
        assertThat(postJson(adminToken, "/api/v1/assessments/" + assessmentId + "/approve", java.util.Map.of())
                .getResponse().getStatus()).isEqualTo(200);

        MvcResult run = postJson(analystToken, "/api/v1/assessments/" + assessmentId + "/run", java.util.Map.of());
        assertThat(run.getResponse().getStatus()).isEqualTo(200);
        JsonNode assessment = json(run);
        assertThat(assessment.get("status").asText()).as(assessment.toString()).isEqualTo("COMPLETED");
        assertThat(assessment.get("summary").get("findingsCreated").asInt()).isGreaterThanOrEqualTo(5);

        MvcResult findingsResult = getPath(viewerToken, "/api/v1/projects/" + projectId + "/findings");
        assertThat(findingsResult.getResponse().getStatus()).isEqualTo(200);
        JsonNode findings = json(findingsResult);
        java.util.List<String> titles = new java.util.ArrayList<>();
        findings.forEach(f -> titles.add(f.get("title").asText()));
        assertThat(titles).contains(
                "Missing Content-Security-Policy header",
                "Server technology disclosure in response headers",
                "Cookie 'SESSION' is set without HttpOnly flag",
                "Permissive CORS policy allows any origin with credentials");
        for (JsonNode f : findings) {
            assertThat(f.get("source").asText()).isEqualTo("WEB_SCAN");
            assertThat(f.get("assessmentId").asText()).isEqualTo(assessmentId);
        }

        // Audit log is admin-only and records approval + run.
        assertThat(getPath(analystToken, "/api/v1/audit").getResponse().getStatus()).isEqualTo(403);
        MvcResult audit = getPath(adminToken, "/api/v1/audit?limit=200");
        assertThat(audit.getResponse().getStatus()).isEqualTo(200);
        String auditText = audit.getResponse().getContentAsString(StandardCharsets.UTF_8);
        assertThat(auditText).contains("ASSESSMENT_APPROVED").contains("ASSESSMENT_STARTED");
    }

    @Test
    void deactivatedTargetBlocksApprovedAssessmentRun() throws Exception {
        String projectId = createProject("Deactivate target project");
        String targetId = addTarget(projectId, "URL", "http://127.0.0.1:" + port);
        String assessmentId = requestAndApprove("WEB", projectId, targetId);
        MvcResult deactivated = mvc.perform(
                org.springframework.test.web.servlet.request.MockMvcRequestBuilders
                        .delete("/api/v1/projects/" + projectId + "/targets/" + targetId)
                        .header("Authorization", "Bearer " + analystToken)).andReturn();
        assertThat(deactivated.getResponse().getStatus()).isEqualTo(200);
        MvcResult run = postJson(analystToken, "/api/v1/assessments/" + assessmentId + "/run", java.util.Map.of());
        assertThat(run.getResponse().getStatus()).isEqualTo(403);
    }

    @Test
    void openApiImportFeedsApiAssessmentWithGraphqlAndAuthFindings() throws Exception {
        String projectId = createProject("API assessment project");
        String targetId = addTarget(projectId, "API", "http://127.0.0.1:" + port + "/graphql");
        String spec = """
                {
                  "openapi": "3.0.3",
                  "info": {"title": "Test API", "version": "1.0.0"},
                  "servers": [{"url": "http://127.0.0.1:%d"}],
                  "security": [{"bearerAuth": []}],
                  "paths": {
                    "/public": {"get": {"summary": "Public status", "security": []}},
                    "/secure": {"post": {"summary": "Create item"}}
                  },
                  "components": {"securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}}}
                }
                """.formatted(port);
        MvcResult imported = postJson(analystToken, "/api/v1/projects/" + projectId + "/openapi", spec);
        assertThat(imported.getResponse().getStatus()).as(imported.getResponse().getContentAsString()).isEqualTo(200);
        assertThat(json(imported).get("endpointsImported").asInt()).isEqualTo(2);

        JsonNode endpoints = json(getPath(viewerToken, "/api/v1/projects/" + projectId + "/endpoints"));
        assertThat(endpoints.size()).isEqualTo(2);
        boolean sawPublic = false;
        for (JsonNode e : endpoints) {
            if ("/public".equals(e.get("path").asText())) {
                sawPublic = true;
                assertThat(e.get("authRequired").asBoolean()).isFalse();
            }
        }
        assertThat(sawPublic).isTrue();

        String assessmentId = requestAndApprove("API", projectId, targetId);
        MvcResult run = postJson(analystToken, "/api/v1/assessments/" + assessmentId + "/run", java.util.Map.of());
        assertThat(run.getResponse().getStatus()).isEqualTo(200);
        JsonNode assessment = json(run);
        assertThat(assessment.get("status").asText()).as(assessment.toString()).isEqualTo("COMPLETED");
        assertThat(assessment.get("summary").get("graphqlChecked").asBoolean()).isTrue();

        JsonNode findings = json(getPath(viewerToken, "/api/v1/projects/" + projectId + "/findings"));
        java.util.List<String> titles = new java.util.ArrayList<>();
        findings.forEach(f -> titles.add(f.get("title").asText()));
        assertThat(titles).contains("GraphQL introspection is enabled",
                "API operations declared without authentication");
    }

    @Test
    void zapAndBurpImportsCreateFindingsAndRejectXxe() throws Exception {
        String projectId = createProject("Import project");
        String zap = """
                {
                  "site": [{
                    "@name": "http://127.0.0.1:%d",
                    "alerts": [
                      {"pluginid": "10038", "alert": "CSP Header Not Set", "riskdesc": "Medium (High)",
                       "desc": "<p>Content Security Policy header is missing.</p>",
                       "solution": "<p>Add a CSP header.</p>", "cweid": "693",
                       "instances": [{"uri": "http://127.0.0.1:%d/", "method": "GET", "evidence": ""}]},
                      {"pluginid": "10035", "alert": "Strict-Transport-Security Header Not Set",
                       "riskdesc": "Low (Medium)", "desc": "HSTS missing.", "solution": "Add HSTS.",
                       "instances": []}
                    ]
                  }]
                }
                """.formatted(port, port);
        MvcResult zapResult = postJson(analystToken, "/api/v1/projects/" + projectId + "/imports/zap", zap);
        assertThat(zapResult.getResponse().getStatus()).as(zapResult.getResponse().getContentAsString()).isEqualTo(200);
        assertThat(json(zapResult).get("imported").asInt()).isEqualTo(2);
        MvcResult zapAgain = postJson(analystToken, "/api/v1/projects/" + projectId + "/imports/zap", zap);
        assertThat(json(zapAgain).get("imported").asInt()).isEqualTo(0);
        assertThat(json(zapAgain).get("skippedDuplicate").asInt()).isEqualTo(2);

        String burp = """
                <?xml version="1.0"?>
                <issues burpVersion="2026.1">
                  <issue>
                    <type>5243392</type>
                    <name>SQL injection</name>
                    <host>http://127.0.0.1:%d</host>
                    <path>/item</path>
                    <location>/item?id=1</location>
                    <severity>High</severity>
                    <confidence>Certain</confidence>
                    <issueDetail>The id parameter appears to be vulnerable to SQL injection.</issueDetail>
                    <remediationDetail>Use parameterized queries.</remediationDetail>
                  </issue>
                </issues>
                """.formatted(port);
        MvcResult burpResult = postJson(analystToken, "/api/v1/projects/" + projectId + "/imports/burp", burp);
        assertThat(burpResult.getResponse().getStatus()).as(burpResult.getResponse().getContentAsString()).isEqualTo(200);
        assertThat(json(burpResult).get("imported").asInt()).isEqualTo(1);
        String burpFindingId = json(burpResult).get("findings").get(0).get("id").asText();

        MvcResult finding = getPath(viewerToken, "/api/v1/findings/" + burpFindingId);
        assertThat(json(finding).get("severity").asText()).isEqualTo("HIGH");
        assertThat(json(finding).get("source").asText()).isEqualTo("BURP");
        JsonNode evidence = json(getPath(viewerToken, "/api/v1/findings/" + burpFindingId + "/evidence"));
        assertThat(evidence.size()).isEqualTo(1);
        assertThat(evidence.get(0).get("content").asText()).contains("SQL injection");

        String xxe = "<?xml version=\"1.0\"?><!DOCTYPE issues [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]>"
                + "<issues><issue><name>&xxe;</name></issue></issues>";
        MvcResult xxeResult = postJson(analystToken, "/api/v1/projects/" + projectId + "/imports/burp", xxe);
        assertThat(xxeResult.getResponse().getStatus()).isEqualTo(400);
    }

    @Test
    void jwtAnalysisCreatesFindingsFromStaticInspection() throws Exception {
        String projectId = createProject("JWT project");
        Base64.Encoder enc = Base64.getUrlEncoder().withoutPadding();
        String token = enc.encodeToString("{\"alg\":\"none\",\"typ\":\"JWT\"}".getBytes(StandardCharsets.UTF_8))
                + "." + enc.encodeToString("{\"sub\":\"user1\",\"role\":\"admin\"}".getBytes(StandardCharsets.UTF_8))
                + ".x";
        MvcResult result = postJson(analystToken, "/api/v1/api-security/jwt/analyze",
                java.util.Map.of("token", token, "projectId", projectId));
        assertThat(result.getResponse().getStatus()).as(result.getResponse().getContentAsString()).isEqualTo(200);
        assertThat(json(result).get("findingsCreated").asInt()).isGreaterThanOrEqualTo(2);
        assertThat(json(result).get("signatureVerified").asBoolean()).isFalse();

        JsonNode findings = json(getPath(viewerToken, "/api/v1/projects/" + projectId + "/findings"));
        java.util.List<String> titles = new java.util.ArrayList<>();
        findings.forEach(f -> titles.add(f.get("title").asText()));
        assertThat(titles).contains("JWT: JWT uses alg=none (unsigned token)",
                "JWT: JWT has no expiration (exp) claim");
    }

    @Test
    void manualFindingWorkflowAndEvidence() throws Exception {
        String projectId = createProject("Finding workflow project");
        MvcResult created = postJson(analystToken, "/api/v1/projects/" + projectId + "/findings",
                java.util.Map.of("title", "Reflected XSS in search", "description", "The q parameter is reflected.",
                        "severity", "high", "cvssScore", 6.1, "category", "XSS",
                        "remediation", "Encode output.", "evidence", "<script>alert(1)</script>"));
        assertThat(created.getResponse().getStatus()).as(created.getResponse().getContentAsString()).isEqualTo(200);
        String findingId = json(created).get("id").asText();
        assertThat(json(created).get("severity").asText()).isEqualTo("HIGH");

        MvcResult patched = mvc.perform(patch("/api/v1/findings/" + findingId)
                .header("Authorization", "Bearer " + analystToken)
                .contentType(MediaType.APPLICATION_JSON)
                .content(mapper.writeValueAsString(java.util.Map.of("status", "REMEDIATED")))).andReturn();
        assertThat(patched.getResponse().getStatus()).isEqualTo(200);
        assertThat(json(patched).get("status").asText()).isEqualTo("REMEDIATED");

        MvcResult evidence = postJson(analystToken, "/api/v1/findings/" + findingId + "/evidence",
                java.util.Map.of("note", "Response snippet", "content", "HTTP/1.1 200 OK"));
        assertThat(evidence.getResponse().getStatus()).isEqualTo(200);
        assertThat(json(getPath(viewerToken, "/api/v1/findings/" + findingId + "/evidence")).size()).isEqualTo(2);

        // VIEWER cannot create findings.
        assertThat(postJson(viewerToken, "/api/v1/projects/" + projectId + "/findings",
                java.util.Map.of("title", "x", "description", "y", "severity", "LOW")).getResponse().getStatus())
                .isEqualTo(403);
    }

    @Test
    void reportsAndDashboardWork() throws Exception {
        String projectId = createProject("Reporting project");
        postJson(analystToken, "/api/v1/projects/" + projectId + "/findings",
                java.util.Map.of("title", "Missing CSP", "description", "No CSP header.", "severity", "MEDIUM",
                        "category", "Security Headers"));
        MvcResult report = postJson(analystToken, "/api/v1/projects/" + projectId + "/reports",
                java.util.Map.of("format", "JSON", "title", "Report <test>"));
        assertThat(report.getResponse().getStatus()).as(report.getResponse().getContentAsString()).isEqualTo(200);
        String reportId = json(report).get("id").asText();
        MvcResult content = getPath(viewerToken, "/api/v1/reports/" + reportId + "/content");
        assertThat(content.getResponse().getStatus()).isEqualTo(200);
        assertThat(content.getResponse().getContentAsString(StandardCharsets.UTF_8))
                .contains("Reporting project").contains("Missing CSP");

        MvcResult html = postJson(analystToken, "/api/v1/projects/" + projectId + "/reports",
                java.util.Map.of("format", "HTML"));
        String htmlId = json(html).get("id").asText();
        MvcResult htmlContent = getPath(viewerToken, "/api/v1/reports/" + htmlId + "/content");
        assertThat(htmlContent.getResponse().getContentType()).contains("text/html");
        assertThat(htmlContent.getResponse().getContentAsString(StandardCharsets.UTF_8))
                .contains("<!DOCTYPE html>").contains("Missing CSP");
        assertThat(json(getPath(viewerToken, "/api/v1/projects/" + projectId + "/reports")).size()).isEqualTo(2);

        MvcResult dash = getPath(viewerToken, "/api/v1/dashboard/overview?projectId=" + projectId);
        assertThat(dash.getResponse().getStatus()).isEqualTo(200);
        JsonNode overview = json(dash);
        assertThat(overview.get("findingsBySeverity").get("MEDIUM").asLong()).isEqualTo(1);
        assertThat(overview.get("projectCount").asLong()).isGreaterThanOrEqualTo(1);
        assertThat(overview.get("exposureScoreNote").asText()).contains("Heuristic");
    }

    @Test
    void agentsAreLimitedToDeclaredToolsAndActiveToolsNeedApprovedAssessment() throws Exception {
        String projectId = createProject("Agent project");
        postJson(analystToken, "/api/v1/projects/" + projectId + "/findings",
                java.util.Map.of("title", "Open finding", "description", "desc", "severity", "LOW"));

        MvcResult triage = postJson(analystToken,
                "/api/v1/projects/" + projectId + "/agents/VULNERABILITY_TRIAGE/run",
                java.util.Map.of("instruction", "Summarize the findings."));
        assertThat(triage.getResponse().getStatus()).as(triage.getResponse().getContentAsString()).isEqualTo(200);
        JsonNode triageRun = json(triage);
        assertThat(triageRun.get("llmUsed").asBoolean()).isFalse();
        assertThat(triageRun.get("output").asText()).contains("Deterministic summary");
        java.util.List<String> tools = new java.util.ArrayList<>();
        triageRun.get("toolsUsed").forEach(t -> tools.add(t.asText()));
        assertThat(tools).contains("LIST_FINDINGS", "LIST_PREDICTIONS");
        assertThat(triageRun.get("output").asText()).contains("Findings recorded: 1");

        String targetId = addTarget(projectId, "URL", "http://127.0.0.1:" + port);
        String webAssessmentId = requestAndApprove("WEB", projectId, targetId);

        // OSINT agent cannot use a WEB assessment.
        MvcResult wrongType = postJson(analystToken,
                "/api/v1/projects/" + projectId + "/agents/OSINT_ANALYST/run",
                java.util.Map.of("assessmentId", webAssessmentId));
        assertThat(wrongType.getResponse().getStatus()).isEqualTo(403);

        // Web agent runs the approved WEB assessment.
        MvcResult webRun = postJson(analystToken,
                "/api/v1/projects/" + projectId + "/agents/WEB_SECURITY_ANALYST/run",
                java.util.Map.of("assessmentId", webAssessmentId));
        assertThat(webRun.getResponse().getStatus()).as(webRun.getResponse().getContentAsString()).isEqualTo(200);
        assertThat(json(webRun).get("toolsUsed").toString()).contains("RUN_WEB_ASSESSMENT");

        // Unapproved assessment is refused for active tools.
        MvcResult pending = postJson(analystToken, "/api/v1/projects/" + projectId + "/assessments",
                java.util.Map.of("type", "WEB", "targetId", targetId));
        String pendingId = json(pending).get("id").asText();
        MvcResult refused = postJson(analystToken,
                "/api/v1/projects/" + projectId + "/agents/WEB_SECURITY_ANALYST/run",
                java.util.Map.of("assessmentId", pendingId));
        assertThat(refused.getResponse().getStatus()).isEqualTo(403);

        assertThat(postJson(analystToken, "/api/v1/projects/" + projectId + "/agents/UNKNOWN/run",
                java.util.Map.of()).getResponse().getStatus()).isEqualTo(400);
        assertThat(json(getPath(viewerToken, "/api/v1/projects/" + projectId + "/agents/runs")).size())
                .isGreaterThanOrEqualTo(2);
        assertThat(json(getPath(viewerToken, "/api/v1/agents")).size()).isEqualTo(7);
    }

    @Test
    void projectAndTargetNotFoundHandling() throws Exception {
        String projectId = createProject("Not found project");
        assertThat(getPath(viewerToken, "/api/v1/projects/" + UUID.randomUUID()).getResponse().getStatus())
                .isEqualTo(404);
        MvcResult badTarget = postJson(analystToken, "/api/v1/projects/" + projectId + "/assessments",
                java.util.Map.of("type", "OSINT", "targetId", UUID.randomUUID().toString()));
        assertThat(badTarget.getResponse().getStatus()).isEqualTo(404);
        String targetId = addTarget(projectId, "URL", "http://127.0.0.1:" + port);
        String ipTargetId = addTarget(projectId, "IP", "127.0.0.1");
        MvcResult wrongType = postJson(analystToken, "/api/v1/projects/" + projectId + "/assessments",
                java.util.Map.of("type", "OSINT", "targetId", ipTargetId));
        assertThat(wrongType.getResponse().getStatus()).isEqualTo(400);
        MvcResult duplicateTarget = postJson(analystToken, "/api/v1/projects/" + projectId + "/targets",
                java.util.Map.of("type", "URL", "value", "http://127.0.0.1:" + port));
        assertThat(duplicateTarget.getResponse().getStatus()).isEqualTo(409);
    }
}
