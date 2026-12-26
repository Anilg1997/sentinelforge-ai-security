package com.sentinelforge.apisec;

import com.sentinelforge.common.audit.AuditService;
import com.sentinelforge.common.error.ApiException;
import com.sentinelforge.findings.FindingRepository;
import com.sentinelforge.project.ProjectService;
import com.sentinelforge.security.AuthenticatedUser;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import java.math.BigDecimal;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/api-security")
public class ApiSecurityController {

    private final JwtAnalyzer jwtAnalyzer;
    private final ProjectService projectService;
    private final FindingRepository findingRepository;
    private final AuditService auditService;

    public ApiSecurityController(JwtAnalyzer jwtAnalyzer, ProjectService projectService,
                                 FindingRepository findingRepository, AuditService auditService) {
        this.jwtAnalyzer = jwtAnalyzer;
        this.projectService = projectService;
        this.findingRepository = findingRepository;
        this.auditService = auditService;
    }

    public record JwtAnalyzeRequest(@NotBlank String token, String projectId, UUID assetId) {
    }

    @PostMapping("/jwt/analyze")
    @PreAuthorize("hasAnyRole('ADMIN','ANALYST')")
    public Map<String, Object> analyzeJwt(@AuthenticationPrincipal AuthenticatedUser actor,
                                          @Valid @RequestBody JwtAnalyzeRequest request) {
        Map<String, Object> analysis = jwtAnalyzer.analyze(request.token());
        @SuppressWarnings("unchecked")
        List<JwtAnalyzer.Issue> issues = (List<JwtAnalyzer.Issue>) analysis.get("issues");
        int findingsCreated = 0;
        if (request.projectId() != null && !request.projectId().isBlank()) {
            projectService.require(request.projectId());
            UUID pid = UUID.fromString(request.projectId());
            for (JwtAnalyzer.Issue issue : issues) {
                if ("INFO".equals(issue.severity()) && !"LONG_LIFETIME".equals(issue.code())) {
                    continue; // Informational notes do not create findings.
                }
                String title = "JWT: " + issue.title();
                if (findingRepository.existsByTitle(pid, title, "JWT_ANALYSIS")) {
                    continue;
                }
                findingRepository.insertFinding(pid, null, request.assetId(), title,
                        issue.title() + ". The token was analyzed as text only; its signature was not verified.",
                        issue.severity(), cvssFor(issue.severity()), "JWT Configuration", "JWT_ANALYSIS",
                        issue.remediation());
                findingsCreated++;
            }
        }
        Map<String, Object> result = new LinkedHashMap<>(analysis);
        result.put("findingsCreated", findingsCreated);
        auditService.record(actor.id(), actor.username(), "JWT_ANALYZED", "project",
                request.projectId(), Map.of("issues", issues.size(), "findingsCreated", findingsCreated));
        return result;
    }

    private static BigDecimal cvssFor(String severity) {
        return switch (severity) {
            case "CRITICAL" -> new BigDecimal("9.8");
            case "HIGH" -> new BigDecimal("7.5");
            case "MEDIUM" -> new BigDecimal("5.3");
            case "LOW" -> new BigDecimal("3.1");
            default -> new BigDecimal("0.0");
        };
    }
}
