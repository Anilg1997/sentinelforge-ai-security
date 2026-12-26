package com.sentinelforge.project;

import com.sentinelforge.common.audit.AuditService;
import com.sentinelforge.common.error.ApiException;
import com.sentinelforge.scope.ScopeGuard;
import com.sentinelforge.security.AuthenticatedUser;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;

@Service
public class ProjectService {

    private final JdbcClient jdbc;
    private final AuditService auditService;
    private final ScopeGuard scopeGuard;

    public ProjectService(JdbcClient jdbc, AuditService auditService, ScopeGuard scopeGuard) {
        this.jdbc = jdbc;
        this.auditService = auditService;
        this.scopeGuard = scopeGuard;
    }

    private static Map<String, Object> mapProject(java.sql.ResultSet rs, int n) throws java.sql.SQLException {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("id", rs.getObject("id", UUID.class));
        row.put("name", rs.getString("name"));
        row.put("description", rs.getString("description"));
        row.put("ownerId", rs.getObject("owner_id", UUID.class));
        row.put("createdAt", rs.getObject("created_at", java.time.OffsetDateTime.class));
        return row;
    }

    public Map<String, Object> create(AuthenticatedUser actor, String name, String description) {
        if (name == null || name.isBlank() || name.length() > 200) {
            throw ApiException.badRequest("Project name is required (max 200 characters)");
        }
        UUID id = UUID.randomUUID();
        jdbc.sql("INSERT INTO project (id, name, description, owner_id) VALUES (:id, :name, :desc, :owner)")
                .param("id", id).param("name", name.trim()).param("desc", description)
                .param("owner", actor.id()).update();
        auditService.record(actor.id(), actor.username(), "PROJECT_CREATED", "project", id.toString(),
                Map.of("name", name));
        return require(id.toString());
    }

    public List<Map<String, Object>> list() {
        return jdbc.sql("SELECT * FROM project ORDER BY created_at DESC").query(ProjectService::mapProject).list();
    }

    public Map<String, Object> require(String id) {
        UUID uuid = parseUuid(id, "project");
        return jdbc.sql("SELECT * FROM project WHERE id = :id").param("id", uuid)
                .query(ProjectService::mapProject).optional()
                .orElseThrow(() -> ApiException.notFound("Project not found"));
    }

    public Map<String, Object> addTarget(AuthenticatedUser actor, String projectId, String type, String value) {
        Map<String, Object> project = require(projectId);
        scopeGuard.validateTargetFormat(type, value);
        String normalizedType = type.toUpperCase();
        String normalizedValue = value.trim();
        UUID id = UUID.randomUUID();
        try {
            jdbc.sql("""
                    INSERT INTO authorized_target (id, project_id, target_type, value)
                    VALUES (:id, :pid, :type, :value)
                    """)
                    .param("id", id).param("pid", project.get("id")).param("type", normalizedType)
                    .param("value", normalizedValue).update();
        } catch (org.springframework.dao.DuplicateKeyException e) {
            throw ApiException.conflict("Target already exists in this project allowlist");
        }
        auditService.record(actor.id(), actor.username(), "TARGET_ADDED", "authorized_target", id.toString(),
                Map.of("projectId", projectId, "type", normalizedType, "value", normalizedValue));
        return Map.of("id", id, "projectId", project.get("id"), "type", normalizedType,
                "value", normalizedValue, "active", true);
    }

    public List<Map<String, Object>> listTargets(String projectId) {
        require(projectId);
        return jdbc.sql("""
                SELECT id, target_type, value, active, created_at FROM authorized_target
                WHERE project_id = CAST(:pid AS uuid) ORDER BY created_at
                """)
                .param("pid", projectId)
                .query((rs, n) -> {
                    Map<String, Object> row = new LinkedHashMap<>();
                    row.put("id", rs.getObject("id", UUID.class));
                    row.put("type", rs.getString("target_type"));
                    row.put("value", rs.getString("value"));
                    row.put("active", rs.getBoolean("active"));
                    row.put("createdAt", rs.getObject("created_at", java.time.OffsetDateTime.class));
                    return row;
                })
                .list();
    }

    public void deactivateTarget(AuthenticatedUser actor, String projectId, String targetId) {
        require(projectId);
        int updated = jdbc.sql("""
                UPDATE authorized_target SET active = FALSE
                WHERE id = CAST(:id AS uuid) AND project_id = CAST(:pid AS uuid)
                """).param("id", targetId).param("pid", projectId).update();
        if (updated == 0) {
            throw ApiException.notFound("Target not found");
        }
        auditService.record(actor.id(), actor.username(), "TARGET_DEACTIVATED", "authorized_target", targetId,
                Map.of("projectId", projectId));
    }

    public static UUID parseUuid(String value, String label) {
        try {
            return UUID.fromString(value);
        } catch (Exception e) {
            throw ApiException.notFound(label + " not found");
        }
    }
}
