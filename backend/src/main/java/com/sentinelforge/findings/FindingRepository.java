package com.sentinelforge.findings;

import java.math.BigDecimal;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;

@Repository
public class FindingRepository {

    private final JdbcClient jdbc;

    public FindingRepository(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    public record NewFinding(UUID id, UUID projectId, UUID assessmentId, UUID assetId, String title,
                             String description, String severity, BigDecimal cvssScore, String category,
                             String source, String status, String remediation) {
    }

    public UUID insert(NewFinding f) {
        jdbc.sql("""
                INSERT INTO finding (id, project_id, assessment_id, asset_id, title, description, severity,
                                     cvss_score, category, source, status, remediation)
                VALUES (:id, :pid, :aid, :assetId, :title, :desc, :sev, :cvss, :cat, :source, :status, :rem)
                """)
                .param("id", f.id()).param("pid", f.projectId()).param("aid", f.assessmentId())
                .param("assetId", f.assetId()).param("title", f.title()).param("desc", f.description())
                .param("sev", f.severity()).param("cvss", f.cvssScore()).param("cat", f.category())
                .param("source", f.source()).param("status", f.status()).param("rem", f.remediation())
                .update();
        return f.id();
    }

    public UUID insertFinding(UUID projectId, UUID assessmentId, UUID assetId, String title, String description,
                              String severity, BigDecimal cvssScore, String category, String source,
                              String remediation) {
        UUID id = UUID.randomUUID();
        return insert(new NewFinding(id, projectId, assessmentId, assetId, title, description, severity,
                cvssScore, category, source, "OPEN", remediation));
    }

    private static Map<String, Object> map(java.sql.ResultSet rs, int n) throws java.sql.SQLException {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("id", rs.getObject("id", UUID.class));
        row.put("projectId", rs.getObject("project_id", UUID.class));
        row.put("assessmentId", rs.getObject("assessment_id", UUID.class));
        row.put("assetId", rs.getObject("asset_id", UUID.class));
        row.put("title", rs.getString("title"));
        row.put("description", rs.getString("description"));
        row.put("severity", rs.getString("severity"));
        row.put("cvssScore", rs.getBigDecimal("cvss_score"));
        row.put("category", rs.getString("category"));
        row.put("source", rs.getString("source"));
        row.put("status", rs.getString("status"));
        row.put("remediation", rs.getString("remediation"));
        row.put("createdAt", rs.getObject("created_at", OffsetDateTime.class));
        row.put("updatedAt", rs.getObject("updated_at", OffsetDateTime.class));
        return row;
    }

    public List<Map<String, Object>> list(UUID projectId, String severity, String status) {
        StringBuilder sql = new StringBuilder("SELECT * FROM finding WHERE project_id = :pid");
        String sev = null;
        String st = null;
        if (severity != null && !severity.isBlank()) {
            sql.append(" AND severity = :sev");
            sev = severity.toUpperCase();
        }
        if (status != null && !status.isBlank()) {
            sql.append(" AND status = :status");
            st = status.toUpperCase();
        }
        sql.append(" ORDER BY CASE severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2"
                + " WHEN 'LOW' THEN 3 ELSE 4 END, created_at DESC");
        var spec = jdbc.sql(sql.toString()).param("pid", projectId);
        if (sev != null) {
            spec = spec.param("sev", sev);
        }
        if (st != null) {
            spec = spec.param("status", st);
        }
        return spec.query(FindingRepository::map).list();
    }

    public java.util.Optional<Map<String, Object>> findById(UUID id) {
        return jdbc.sql("SELECT * FROM finding WHERE id = :id").param("id", id)
                .query(FindingRepository::map).optional();
    }

    public void updateStatus(UUID id, String status) {
        jdbc.sql("UPDATE finding SET status = :status, updated_at = now() WHERE id = :id")
                .param("status", status).param("id", id).update();
    }

    public void updateRemediation(UUID id, String remediation) {
        jdbc.sql("UPDATE finding SET remediation = :rem, updated_at = now() WHERE id = :id")
                .param("rem", remediation).param("id", id).update();
    }

    public void updateSeverity(UUID id, String severity) {
        jdbc.sql("UPDATE finding SET severity = :sev, updated_at = now() WHERE id = :id")
                .param("sev", severity).param("id", id).update();
    }

    public UUID addEvidence(UUID findingId, String note, String contentType, String content, String source) {
        UUID id = UUID.randomUUID();
        jdbc.sql("""
                INSERT INTO evidence (id, finding_id, note, content_type, content, source)
                VALUES (:id, :fid, :note, :ct, :content, :source)
                """)
                .param("id", id).param("fid", findingId).param("note", note)
                .param("ct", contentType == null ? "text/plain" : contentType)
                .param("content", content).param("source", source == null ? "manual" : source).update();
        return id;
    }

    public List<Map<String, Object>> listEvidence(UUID findingId) {
        return jdbc.sql("""
                SELECT id, note, content_type, content, source, created_at
                FROM evidence WHERE finding_id = :fid ORDER BY created_at
                """)
                .param("fid", findingId)
                .query((rs, n) -> Map.<String, Object>of(
                        "id", rs.getObject("id", UUID.class),
                        "note", rs.getString("note") == null ? "" : rs.getString("note"),
                        "contentType", rs.getString("content_type"),
                        "content", rs.getString("content") == null ? "" : rs.getString("content"),
                        "source", rs.getString("source"),
                        "createdAt", rs.getObject("created_at", OffsetDateTime.class))).list();
    }

    public boolean existsByTitle(UUID projectId, String title, String source) {
        return jdbc.sql("SELECT count(*) FROM finding WHERE project_id = :pid AND title = :title AND source = :src")
                .param("pid", projectId).param("title", title).param("src", source)
                .query(Long.class).single() > 0;
    }
}
