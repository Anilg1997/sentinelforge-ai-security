package com.sentinelforge.asset;

import com.fasterxml.jackson.databind.JsonNode;
import com.sentinelforge.common.audit.AuditService;
import com.sentinelforge.common.error.ApiException;
import com.sentinelforge.common.json.Json;
import com.sentinelforge.project.ProjectService;
import com.sentinelforge.security.AuthenticatedUser;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.springframework.stereotype.Service;

/**
 * Imports an OpenAPI 3.x or Swagger 2.0 specification.
 * Creates one API asset and one endpoint row for each operation.
 */
@Service
public class OpenApiImportService {

    private static final Set<String> METHODS =
            Set.of("get", "put", "post", "delete", "options", "head", "patch", "trace");

    private final AssetRepository assetRepository;
    private final ProjectService projectService;
    private final AuditService auditService;

    public OpenApiImportService(AssetRepository assetRepository, ProjectService projectService,
                                AuditService auditService) {
        this.assetRepository = assetRepository;
        this.projectService = projectService;
        this.auditService = auditService;
    }

    public Map<String, Object> importSpec(AuthenticatedUser actor, String projectId, String rawSpec) {
        projectService.require(projectId);
        if (rawSpec == null || rawSpec.isBlank()) {
            throw ApiException.badRequest("OpenAPI specification body is required");
        }
        JsonNode root;
        try {
            root = Json.mapper().readTree(rawSpec);
        } catch (Exception e) {
            throw ApiException.badRequest("Body is not valid JSON");
        }
        if (root == null || (!root.has("openapi") && !root.has("swagger"))) {
            throw ApiException.badRequest("Specification must contain 'openapi' (3.x) or 'swagger' (2.0)");
        }
        JsonNode paths = root.get("paths");
        if (paths == null || !paths.isObject() || paths.isEmpty()) {
            throw ApiException.badRequest("Specification has no paths");
        }
        UUID pid = UUID.fromString(projectId);
        String version = root.path("openapi").asText(root.path("swagger").asText("unknown"));
        String title = root.path("info").path("title").asText("Untitled API");
        String apiVersion = root.path("info").path("version").asText("");
        List<String> servers = new ArrayList<>();
        if (root.has("servers") && root.get("servers").isArray()) {
            root.get("servers").forEach(s -> servers.add(s.path("url").asText()));
        }
        if (root.has("host")) {
            String scheme = root.path("schemes").path(0).asText("https");
            String basePath = root.path("basePath").asText("");
            servers.add(scheme + "://" + root.path("host").asText() + basePath);
        }
        boolean globalSecurity = root.has("security") && root.get("security").isArray()
                && !root.get("security").isEmpty();

        Map<String, Object> meta = new LinkedHashMap<>();
        meta.put("specVersion", version);
        meta.put("apiVersion", apiVersion);
        meta.put("servers", servers);
        meta.put("globalSecurity", globalSecurity);
        String assetValue = servers.isEmpty() ? title + (apiVersion.isBlank() ? "" : " " + apiVersion)
                : servers.get(0) + " (" + title + ")";
        UUID assetId = assetRepository.upsertAsset(pid, "API", assetValue, "openapi", meta);

        int imported = 0;
        Iterator<Map.Entry<String, JsonNode>> pathEntries = paths.fields();
        while (pathEntries.hasNext()) {
            Map.Entry<String, JsonNode> pathEntry = pathEntries.next();
            String path = pathEntry.getKey();
            JsonNode pathItem = pathEntry.getValue();
            Iterator<Map.Entry<String, JsonNode>> ops = pathItem.fields();
            while (ops.hasNext()) {
                Map.Entry<String, JsonNode> op = ops.next();
                String method = op.getKey().toLowerCase();
                if (!METHODS.contains(method)) {
                    continue;
                }
                JsonNode operation = op.getValue();
                String summary = operation.path("summary").asText(operation.path("operationId").asText(""));
                boolean authRequired = globalSecurity;
                if (operation.has("security")) {
                    JsonNode sec = operation.get("security");
                    authRequired = sec.isArray() && !sec.isEmpty();
                }
                assetRepository.upsertEndpoint(pid, assetId, method.toUpperCase(), path,
                        summary.isBlank() ? null : summary, authRequired, "openapi");
                imported++;
            }
        }
        auditService.record(actor.id(), actor.username(), "OPENAPI_IMPORTED", "project", projectId,
                Map.of("title", title, "endpoints", imported));
        return Map.of("assetId", assetId, "title", title, "endpointsImported", imported,
                "specVersion", version, "servers", servers);
    }
}
