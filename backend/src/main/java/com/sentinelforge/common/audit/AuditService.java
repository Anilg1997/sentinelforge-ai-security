package com.sentinelforge.common.audit;

import com.sentinelforge.common.json.Json;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;

/**
 * Append-only audit log for security-relevant actions.
 */
@Service
public class AuditService {

    private final JdbcClient jdbc;

    public AuditService(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    public void record(UUID actorId, String actorName, String action, String resourceType,
                       String resourceId, Map<String, Object> details) {
        jdbc.sql("""
                INSERT INTO audit_event (id, actor_id, actor_name, action, resource_type, resource_id, details)
                VALUES (:id, :actorId, :actorName, :action, :resourceType, :resourceId, CAST(:details AS jsonb))
                """)
                .param("id", UUID.randomUUID())
                .param("actorId", actorId)
                .param("actorName", actorName == null ? "system" : actorName)
                .param("action", action)
                .param("resourceType", resourceType)
                .param("resourceId", resourceId)
                .param("details", Json.write(details == null ? Map.of() : details))
                .update();
    }

    public List<Map<String, Object>> recent(int limit) {
        int capped = Math.max(1, Math.min(limit, 500));
        return jdbc.sql("""
                SELECT id, actor_name, action, resource_type, resource_id, details, created_at
                FROM audit_event ORDER BY created_at DESC LIMIT :limit
                """)
                .param("limit", capped)
                .query((rs, rowNum) -> {
                    Map<String, Object> row = new java.util.LinkedHashMap<>();
                    row.put("id", rs.getObject("id", UUID.class));
                    row.put("actor", rs.getString("actor_name"));
                    row.put("action", rs.getString("action"));
                    row.put("resourceType", rs.getString("resource_type"));
                    row.put("resourceId", rs.getString("resource_id"));
                    row.put("details", Json.read(rs.getString("details"), Map.class));
                    row.put("createdAt", rs.getObject("created_at", java.time.OffsetDateTime.class));
                    return row;
                })
                .list();
    }
}
