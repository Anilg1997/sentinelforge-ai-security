package com.sentinelforge.assessment;

import com.sentinelforge.apisec.ApiSecurityScanner;
import com.sentinelforge.common.audit.AuditService;
import com.sentinelforge.common.error.ApiException;
import com.sentinelforge.osint.OsintService;
import com.sentinelforge.project.ProjectService;
import com.sentinelforge.scope.ScopeGuard;
import com.sentinelforge.security.AuthenticatedUser;
import com.sentinelforge.websec.WebSecurityScanner;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.stereotype.Service;

/**
 * Assessment lifecycle:
 * PENDING_APPROVAL -> APPROVED (human, ADMIN) -> RUNNING -> COMPLETED | FAILED.
 * Active testing runs only after approval and only inside the allowlist.
 */
@Service
public class AssessmentService {

    private static final java.util.Set<String> TYPES = java.util.Set.of("WEB", "API", "OSINT");

    private final AssessmentRepository repository;
    private final ProjectService projectService;
    private final ScopeGuard scopeGuard;
    private final AuditService auditService;
    private final WebSecurityScanner webSecurityScanner;
    private final ApiSecurityScanner apiSecurityScanner;
    private final OsintService osintService;

    public AssessmentService(AssessmentRepository repository, ProjectService projectService, ScopeGuard scopeGuard,
                             AuditService auditService, WebSecurityScanner webSecurityScanner,
                             ApiSecurityScanner apiSecurityScanner, OsintService osintService) {
        this.repository = repository;
        this.projectService = projectService;
        this.scopeGuard = scopeGuard;
        this.auditService = auditService;
        this.webSecurityScanner = webSecurityScanner;
        this.apiSecurityScanner = apiSecurityScanner;
        this.osintService = osintService;
    }

    public Map<String, Object> request(AuthenticatedUser actor, String projectId, String type, String targetId) {
        projectService.require(projectId);
        String normalizedType = type == null ? "" : type.toUpperCase();
        if (!TYPES.contains(normalizedType)) {
            throw ApiException.badRequest("Assessment type must be WEB, API or OSINT");
        }
        if (targetId == null || targetId.isBlank()) {
            throw ApiException.badRequest("targetId is required");
        }
        Map<String, Object> target = scopeGuard.requireActiveTarget(projectId, targetId);
        String targetType = (String) target.get("type");
        validateTargetTypeForAssessment(normalizedType, targetType);
        Map<String, Object> created = repository.insert(UUID.fromString(projectId),
                (UUID) target.get("id"), normalizedType, actor.id());
        auditService.record(actor.id(), actor.username(), "ASSESSMENT_REQUESTED", "assessment",
                created.get("id").toString(), Map.of("projectId", projectId, "type", normalizedType,
                        "target", target.get("value")));
        return created;
    }

    private static void validateTargetTypeForAssessment(String assessmentType, String targetType) {
        boolean ok = switch (assessmentType) {
            case "WEB", "API" -> targetType.equals("URL") || targetType.equals("API");
            case "OSINT" -> targetType.equals("DOMAIN") || targetType.equals("URL") || targetType.equals("API");
            default -> false;
        };
        if (!ok) {
            throw ApiException.badRequest("Target type " + targetType + " is not valid for " + assessmentType
                    + " assessments");
        }
    }

    public List<Map<String, Object>> list(String projectId) {
        projectService.require(projectId);
        return repository.listByProject(UUID.fromString(projectId));
    }

    public Map<String, Object> get(String id) {
        return repository.require(ProjectService.parseUuid(id, "assessment"));
    }

    public Map<String, Object> approve(AuthenticatedUser actor, String id) {
        Map<String, Object> assessment = get(id);
        if (!"PENDING_APPROVAL".equals(assessment.get("status"))) {
            throw ApiException.conflict("Only assessments with status PENDING_APPROVAL can be approved");
        }
        UUID uuid = (UUID) assessment.get("id");
        repository.approve(uuid, actor.id());
        auditService.record(actor.id(), actor.username(), "ASSESSMENT_APPROVED", "assessment", id,
                Map.of("projectId", assessment.get("projectId").toString()));
        return get(id);
    }

    public Map<String, Object> reject(AuthenticatedUser actor, String id) {
        Map<String, Object> assessment = get(id);
        if (!"PENDING_APPROVAL".equals(assessment.get("status"))) {
            throw ApiException.conflict("Only assessments with status PENDING_APPROVAL can be rejected");
        }
        repository.setStatus((UUID) assessment.get("id"), "REJECTED");
        auditService.record(actor.id(), actor.username(), "ASSESSMENT_REJECTED", "assessment", id, Map.of());
        return get(id);
    }

    public Map<String, Object> run(AuthenticatedUser actor, String id) {
        Map<String, Object> assessment = get(id);
        String status = (String) assessment.get("status");
        if (!"APPROVED".equals(status)) {
            throw ApiException.conflict("Assessment must be APPROVED before it can run");
        }
        UUID uuid = (UUID) assessment.get("id");
        String projectId = assessment.get("projectId").toString();
        String targetId = assessment.get("targetId").toString();
        String type = (String) assessment.get("type");
        Map<String, Object> target = scopeGuard.requireActiveTarget(projectId, targetId);
        String targetType = (String) target.get("type");
        String targetValue = (String) target.get("value");

        // Re-check scope at run time. The allowlist may have changed after approval.
        if (type.equals("WEB") || type.equals("API")) {
            scopeGuard.assertUrlInScope(projectId, targetValue);
        } else {
            scopeGuard.assertAddressPolicy(scopeGuard.targetHost(targetType, targetValue));
        }

        repository.markRunning(uuid);
        auditService.record(actor.id(), actor.username(), "ASSESSMENT_STARTED", "assessment", id,
                Map.of("type", type, "target", targetValue));
        Map<String, Object> summary = new LinkedHashMap<>();
        try {
            switch (type) {
                case "WEB" -> summary = webSecurityScanner.scan(projectId, uuid, targetValue);
                case "API" -> summary = apiSecurityScanner.scan(projectId, uuid, targetValue);
                case "OSINT" -> summary = osintService.collect(projectId, uuid, targetValue);
                default -> throw new IllegalStateException("Unsupported assessment type " + type);
            }
            repository.markFinished(uuid, "COMPLETED", null, summary);
            auditService.record(actor.id(), actor.username(), "ASSESSMENT_COMPLETED", "assessment", id,
                    Map.of("type", type, "summary", summary));
        } catch (Exception e) {
            String message = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
            repository.markFinished(uuid, "FAILED", message, summary);
            auditService.record(actor.id(), actor.username(), "ASSESSMENT_FAILED", "assessment", id,
                    Map.of("type", type, "error", message));
        }
        return get(id);
    }
}
