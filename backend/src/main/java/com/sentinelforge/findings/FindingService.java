package com.sentinelforge.findings;

import com.sentinelforge.common.audit.AuditService;
import com.sentinelforge.common.error.ApiException;
import com.sentinelforge.project.ProjectService;
import com.sentinelforge.security.AuthenticatedUser;
import java.math.BigDecimal;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.springframework.stereotype.Service;

@Service
public class FindingService {

    public static final Set<String> SEVERITIES = Set.of("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO");
    public static final Set<String> STATUSES =
            Set.of("OPEN", "TRIAGED", "IN_REVIEW", "REMEDIATED", "ACCEPTED_RISK", "FALSE_POSITIVE");

    private final FindingRepository repository;
    private final ProjectService projectService;
    private final AuditService auditService;

    public FindingService(FindingRepository repository, ProjectService projectService, AuditService auditService) {
        this.repository = repository;
        this.projectService = projectService;
        this.auditService = auditService;
    }

    public Map<String, Object> createManual(AuthenticatedUser actor, String projectId, String title,
                                            String description, String severity, BigDecimal cvssScore,
                                            String category, UUID assetId, String remediation,
                                            String evidence) {
        projectService.require(projectId);
        if (title == null || title.isBlank() || title.length() > 500) {
            throw ApiException.badRequest("title is required (max 500 characters)");
        }
        if (description == null || description.isBlank()) {
            throw ApiException.badRequest("description is required");
        }
        String sev = normalizeSeverity(severity);
        if (sev == null) {
            throw ApiException.badRequest("severity must be CRITICAL, HIGH, MEDIUM, LOW or INFO");
        }
        if (cvssScore != null && (cvssScore.compareTo(BigDecimal.ZERO) < 0
                || cvssScore.compareTo(BigDecimal.TEN) > 0)) {
            throw ApiException.badRequest("cvssScore must be between 0.0 and 10.0");
        }
        UUID id = repository.insertFinding(UUID.fromString(projectId), null, assetId, title.trim(), description,
                sev, cvssScore, category, "MANUAL", remediation);
        if (evidence != null && !evidence.isBlank()) {
            repository.addEvidence(id, "Manual evidence", "text/plain", evidence, "manual");
        }
        auditService.record(actor.id(), actor.username(), "FINDING_CREATED", "finding", id.toString(),
                Map.of("projectId", projectId, "severity", sev));
        return require(id.toString());
    }

    public List<Map<String, Object>> list(String projectId, String severity, String status) {
        projectService.require(projectId);
        return repository.list(UUID.fromString(projectId), severity, status);
    }

    public Map<String, Object> require(String id) {
        UUID uuid = ProjectService.parseUuid(id, "finding");
        return repository.findById(uuid).orElseThrow(() -> ApiException.notFound("Finding not found"));
    }

    public Map<String, Object> update(AuthenticatedUser actor, String id, String status, String remediation,
                                      String severity) {
        Map<String, Object> existing = require(id);
        UUID uuid = (UUID) existing.get("id");
        if (status != null) {
            String normalized = status.toUpperCase(Locale.ROOT);
            if (!STATUSES.contains(normalized)) {
                throw ApiException.badRequest("status must be one of " + STATUSES);
            }
            repository.updateStatus(uuid, normalized);
        }
        if (remediation != null) {
            repository.updateRemediation(uuid, remediation);
        }
        if (severity != null) {
            String sev = normalizeSeverity(severity);
            if (sev == null) {
                throw ApiException.badRequest("severity must be CRITICAL, HIGH, MEDIUM, LOW or INFO");
            }
            repository.updateSeverity(uuid, sev);
        }
        auditService.record(actor.id(), actor.username(), "FINDING_UPDATED", "finding", id,
                Map.of("status", status == null ? "" : status, "severity", severity == null ? "" : severity));
        return require(id);
    }

    public Map<String, Object> addEvidence(AuthenticatedUser actor, String findingId, String note,
                                           String contentType, String content, String source) {
        require(findingId);
        if (content == null || content.isBlank()) {
            throw ApiException.badRequest("Evidence content is required");
        }
        if (content.length() > 200_000) {
            throw ApiException.badRequest("Evidence content is too large (max 200000 characters)");
        }
        UUID id = repository.addEvidence(UUID.fromString(findingId), note, contentType, content, source);
        auditService.record(actor.id(), actor.username(), "EVIDENCE_ADDED", "evidence", id.toString(),
                Map.of("findingId", findingId));
        return Map.of("id", id, "findingId", findingId);
    }

    public List<Map<String, Object>> listEvidence(String findingId) {
        require(findingId);
        return repository.listEvidence(UUID.fromString(findingId));
    }

    public static String normalizeSeverity(String severity) {
        if (severity == null) {
            return null;
        }
        String s = severity.trim().toUpperCase(Locale.ROOT);
        return switch (s) {
            case "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO" -> s;
            case "INFORMATIONAL", "INFORMATION" -> "INFO";
            default -> null;
        };
    }

    public static String stripHtml(String html) {
        if (html == null) {
            return "";
        }
        return html.replaceAll("(?s)<[^>]*>", " ")
                .replace("&nbsp;", " ").replace("&amp;", "&").replace("&lt;", "<")
                .replace("&gt;", ">").replace("&quot;", "\"")
                .replaceAll("\\s+", " ").trim();
    }
}
