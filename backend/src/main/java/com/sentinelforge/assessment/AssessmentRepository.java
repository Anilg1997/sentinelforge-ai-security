package com.sentinelforge.assessment;

import com.sentinelforge.common.json.Json;
import java.time.OffsetDateTime;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class AssessmentRepository {

    private final JdbcClient jdbc;

    public AssessmentRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    private static Map<String, Object> map(java.sql.ResultSet rs, int n) throws java.sql.SQLException {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("id", rs.getObject("id", UUID.class));
        row.put("projectId", rs.getObject("project_id", UUID.class));
        row.put("targetId", rs.getObject("target_id", UUID.class));
        row.put("type", rs.getString("type"));
        row.put("status", rs.getString("status"));
        row.put("requestedBy", rs.getObject("requested_by", UUID.class));
        row.put("approvedBy", rs.getObject("approved_by", UUID.class));
        row.put("approvedAt", rs.getObject("approved_at", OffsetDateTime.class));
        row.put("startedAt", rs.getObject("started_at", OffsetDateTime.class));
        row.put("finishedAt", rs.getObject("finished_at", OffsetDateTime.class));
        row.put("errorMessage", rs.getString("error_message"));
        row.put("summary", Json.read(rs.getString("summary"), Map.class));
        row.put("createdAt", rs.getObject("created_at", OffsetDateTime.class));
        return row;
    }

    public Map<String, Object> insert(UUID projectId, UUID targetId, String type, UUID requestedBy) {
        UUID id = UUID.randomUUID();
        jdbc.sql("""
                INSERT INTO assessment (id, project_id, target_id, type, status, requested_by)
                VALUES (:id, :pid, :tid, :type, 'PENDING_APPROVAL', :by)
                """)
                .param("id", id).param("pid", projectId).param("tid", targetId)
                .param("type", type).param("by", requestedBy).update();
        return require(id);
    }

    public Optional<Map<String, Object>> findById(UUID id) {
        return jdbc.sql("SELECT * FROM assessment WHERE id = :id").param("id", id)
                .query(AssessmentRepository::map).optional();
    }

    public Map<String, Object> require(UUID id) {
        return findById(id).orElseThrow(
                () -> com.sentinelforge.common.error.ApiException.notFound("Assessment not found"));
    }

    public List<Map<String, Object>> listByProject(UUID projectId) {
        return jdbc.sql("SELECT * FROM assessment WHERE project_id = :pid ORDER BY created_at DESC")
                .param("pid", projectId).query(AssessmentRepository::map).list();
    }

    public void approve(UUID id, UUID approvedBy) {
        jdbc.sql("""
                UPDATE assessment SET status = 'APPROVED', approved_by = :by, approved_at = now()
                WHERE id = :id
                """).param("by", approvedBy).param("id", id).update();
    }

    public void setStatus(UUID id, String status) {
        jdbc.sql("UPDATE assessment SET status = :status WHERE id = :id")
                .param("status", status).param("id", id).update();
    }

    public void markRunning(UUID id) {
        jdbc.sql("UPDATE assessment SET status = 'RUNNING', started_at = now(), error_message = NULL WHERE id = :id")
                .param("id", id).update();
    }

    public void markFinished(UUID id, String status, String errorMessage, Map<String, Object> summary) {
        jdbc.sql("""
                UPDATE assessment SET status = :status, finished_at = now(), error_message = :err,
                       summary = CAST(:summary AS jsonb)
                WHERE id = :id
                """)
                .param("status", status).param("err", errorMessage).param("summary", Json.write(summary))
                .param("id", id).update();
    }
}
