package com.sentinelforge.dashboard;

import com.sentinelforge.common.json.Json;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/dashboard")
public class DashboardController {

    private final JdbcClient jdbc;

    public DashboardController(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    @GetMapping("/overview")
    public Map<String, Object> overview(@RequestParam(required = false) String projectId) {
        UUID pid = projectId == null || projectId.isBlank() ? null : UUID.fromString(projectId);
        String scope = pid == null ? "" : " AND project_id = :pid";
        Map<String, Object> result = new LinkedHashMap<>();

        result.put("projectCount", scalar("SELECT count(*) FROM project"));
        result.put("assetCount", scalar("SELECT count(*) FROM asset WHERE 1=1" + scope, pid));
        result.put("endpointCount", scalar("SELECT count(*) FROM endpoint WHERE 1=1" + scope, pid));
        result.put("assessmentCount", scalar("SELECT count(*) FROM assessment WHERE 1=1" + scope, pid));
        result.put("reportCount", scalar("SELECT count(*) FROM report WHERE 1=1" + scope, pid));
        result.put("agentRunCount", scalar("SELECT count(*) FROM agent_run WHERE 1=1" + scope, pid));
        result.put("subdomainCount", scalar(
                "SELECT count(*) FROM asset WHERE asset_type = 'SUBDOMAIN'" + scope, pid));
        result.put("technologyCount", scalar(
                "SELECT count(*) FROM asset WHERE asset_type = 'TECHNOLOGY'" + scope, pid));

        Map<String, Long> findingsBySeverity = new LinkedHashMap<>();
        for (String sev : List.of("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")) {
            findingsBySeverity.put(sev, countBy("finding", "severity", sev, pid));
        }
        result.put("findingsBySeverity", findingsBySeverity);

        Map<String, Long> findingsByStatus = new LinkedHashMap<>();
        for (String st : List.of("OPEN", "TRIAGED", "IN_REVIEW", "REMEDIATED", "ACCEPTED_RISK", "FALSE_POSITIVE")) {
            findingsByStatus.put(st, countBy("finding", "status", st, pid));
        }
        result.put("findingsByStatus", findingsByStatus);

        Map<String, Long> assessmentsByStatus = new LinkedHashMap<>();
        for (String st : List.of("PENDING_APPROVAL", "APPROVED", "RUNNING", "COMPLETED", "REJECTED", "FAILED")) {
            assessmentsByStatus.put(st, countBy("assessment", "status", st, pid));
        }
        result.put("assessmentsByStatus", assessmentsByStatus);

        result.put("predictionCount", scalar(
                "SELECT count(*) FROM ml_prediction p JOIN finding f ON f.id = p.finding_id WHERE 1=1"
                        + (pid == null ? "" : " AND f.project_id = :pid"), pid));
        result.put("exposureScore", exposureScore(pid, findingsBySeverity, findingsByStatus));

        List<Map<String, Object>> recentFindings = jdbc.sql(
                "SELECT id, project_id, title, severity, status, source, created_at FROM finding WHERE 1=1"
                        + scope + " ORDER BY created_at DESC LIMIT 8")
                .param("pid", pid)
                .query((rs, n) -> Map.<String, Object>of(
                        "id", rs.getObject("id", UUID.class),
                        "projectId", rs.getObject("project_id", UUID.class),
                        "title", rs.getString("title"),
                        "severity", rs.getString("severity"),
                        "status", rs.getString("status"),
                        "source", rs.getString("source"),
                        "createdAt", rs.getObject("created_at", java.time.OffsetDateTime.class))).list();
        result.put("recentFindings", recentFindings);

        List<Map<String, Object>> recentAgentRuns = jdbc.sql(
                "SELECT id, project_id, agent_name, status, llm_used, tools_used, created_at FROM agent_run WHERE 1=1"
                        + scope + " ORDER BY created_at DESC LIMIT 8")
                .param("pid", pid)
                .query((rs, n) -> {
                    Map<String, Object> m = new LinkedHashMap<>();
                    m.put("id", rs.getObject("id", UUID.class));
                    m.put("projectId", rs.getObject("project_id", UUID.class));
                    m.put("agent", rs.getString("agent_name"));
                    m.put("status", rs.getString("status"));
                    m.put("llmUsed", rs.getBoolean("llm_used"));
                    m.put("toolsUsed", Json.read(rs.getString("tools_used"), List.class));
                    m.put("createdAt", rs.getObject("created_at", java.time.OffsetDateTime.class));
                    return m;
                }).list();
        result.put("recentAgentRuns", recentAgentRuns);

        result.put("exposureScoreNote", "Heuristic score from open finding severities (0-100). Not an ML prediction.");
        return result;
    }

    private long scalar(String sql) {
        return scalar(sql, null);
    }

    private long scalar(String sql, UUID pid) {
        var spec = jdbc.sql(sql);
        if (pid != null) {
            spec = spec.param("pid", pid);
        }
        return spec.query(Long.class).single();
    }

    private long countBy(String table, String column, String value, UUID pid) {
        String sql = "SELECT count(*) FROM " + table + " WHERE " + column + " = :val"
                + (pid == null ? "" : " AND project_id = :pid");
        var spec = jdbc.sql(sql).param("val", value);
        if (pid != null) {
            spec = spec.param("pid", pid);
        }
        return spec.query(Long.class).single();
    }

    private int exposureScore(UUID pid, Map<String, Long> bySeverity, Map<String, Long> byStatus) {
        if (byStatus.get("REMEDIATED") + byStatus.get("FALSE_POSITIVE")
                >= byStatus.values().stream().mapToLong(Long::longValue).sum()) {
            return 0;
        }
        double score = bySeverity.get("CRITICAL") * 25.0 + bySeverity.get("HIGH") * 12.0
                + bySeverity.get("MEDIUM") * 5.0 + bySeverity.get("LOW") * 1.5;
        return (int) Math.min(100, Math.round(score));
    }
}
