package com.sentinelforge.asset;

import com.sentinelforge.common.audit.AuditService;
import com.sentinelforge.common.error.ApiException;
import com.sentinelforge.project.ProjectService;
import com.sentinelforge.security.AuthenticatedUser;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.springframework.stereotype.Service;

@Service
public class AssetService {

    private static final Set<String> ALLOWED_TYPES = Set.of(
            "DOMAIN", "SUBDOMAIN", "IP", "URL", "API", "TECHNOLOGY", "GRAPHQL", "CERTIFICATE");

    private final AssetRepository assetRepository;
    private final ProjectService projectService;
    private final AuditService auditService;

    public AssetService(AssetRepository assetRepository, ProjectService projectService, AuditService auditService) {
        this.assetRepository = assetRepository;
        this.projectService = projectService;
        this.auditService = auditService;
    }

    public Map<String, Object> addManual(AuthenticatedUser actor, String projectId, String type, String value,
                                         String source, Map<String, Object> metadata) {
        projectService.require(projectId);
        if (type == null || value == null || value.isBlank()) {
            throw ApiException.badRequest("Asset type and value are required");
        }
        String normalizedType = type.toUpperCase();
        if (!ALLOWED_TYPES.contains(normalizedType)) {
            throw ApiException.badRequest("Asset type must be one of " + ALLOWED_TYPES);
        }
        UUID id = assetRepository.upsertAsset(UUID.fromString(projectId), normalizedType, value.trim(),
                source == null || source.isBlank() ? "manual" : source, metadata);
        auditService.record(actor.id(), actor.username(), "ASSET_ADDED", "asset", id.toString(),
                Map.of("projectId", projectId, "type", normalizedType, "value", value.trim()));
        return Map.of("id", id, "projectId", projectId, "type", normalizedType, "value", value.trim());
    }

    public List<Map<String, Object>> listAssets(String projectId, String type) {
        projectService.require(projectId);
        return assetRepository.listAssets(projectId, type);
    }

    public List<Map<String, Object>> listEndpoints(String projectId) {
        projectService.require(projectId);
        return assetRepository.listEndpoints(projectId);
    }

    public List<Map<String, Object>> listRelations(String projectId) {
        projectService.require(projectId);
        return assetRepository.listRelations(projectId);
    }
}
