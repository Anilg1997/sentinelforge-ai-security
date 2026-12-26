package com.sentinelforge.ml;

import com.sentinelforge.common.audit.AuditService;
import com.sentinelforge.common.error.ApiException;
import com.sentinelforge.common.json.Json;
import com.sentinelforge.findings.FindingRepository;
import com.sentinelforge.findings.FindingService;
import com.sentinelforge.project.ProjectService;
import com.sentinelforge.security.AuthenticatedUser;
import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;

@Service
public class MlService {

    private static final String DISCLAIMER =
            "ML estimate only. A prediction does not prove that a vulnerability exists and does not replace human review.";

    private final MlClient mlClient;
    private final FindingRepository findingRepository;
    private final ProjectService projectService;
    private final AuditService auditService;
    private final JdbcClient jdbc;

    public MlService(MlClient mlClient, FindingRepository findingRepository, ProjectService projectService,
                     AuditService auditService, JdbcClient jdbc) {
        this.mlClient = mlClient;
        this.findingRepository = findingRepository;
        this.projectService = projectService;
        this.auditService = auditService;
        this.jdbc = jdbc;
    }

    public Map<String, Object> triageFinding(AuthenticatedUser actor, String findingId) {
        Map<String, Object> finding = findingRepository.findById(ProjectService.parseUuid(findingId, "finding"))
                .orElseThrow(() -> ApiException.notFound("Finding not found"));
        Map<String, Object> prediction = triageMap(finding);
        storePrediction((UUID) finding.get("id"), prediction);
        auditService.record(actor.id(), actor.username(), "ML_TRIAGE", "finding", findingId,
                Map.of("modelVersion", String.valueOf(prediction.get("model_version"))));
        return prediction;
    }

    public Map<String, Object> triageProject(AuthenticatedUser actor, String projectId) {
        projectService.require(projectId);
        List<Map<String, Object>> findings = findingRepository.list(UUID.fromString(projectId), null, null);
        List<Map<String, Object>> results = new ArrayList<>();
        for (Map<String, Object> finding : findings) {
            if ("REMEDIATED".equals(finding.get("status")) || "FALSE_POSITIVE".equals(finding.get("status"))) {
                continue;
            }
            Map<String, Object> prediction = triageMap(finding);
            storePrediction((UUID) finding.get("id"), prediction);
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("findingId", finding.get("id"));
            item.put("title", finding.get("title"));
            item.put("severity", finding.get("severity"));
            item.putAll(prediction);
            results.add(item);
        }
        auditService.record(actor.id(), actor.username(), "ML_BATCH_TRIAGE", "project", projectId,
                Map.of("findings", results.size()));
        return Map.of("projectId", projectId, "items", results, "disclaimer", DISCLAIMER);
    }

    public List<Map<String, Object>> predictions(String projectId) {
        projectService.require(projectId);
        return jdbc.sql("""
                SELECT p.id, p.finding_id, f.title, p.model_version, p.predicted_category, p.priority,
                       p.risk_score, p.is_anomaly, p.reasons, p.disclaimer, p.created_at
                FROM ml_prediction p JOIN finding f ON f.id = p.finding_id
                WHERE f.project_id = CAST(:pid AS uuid)
                ORDER BY p.created_at DESC
                """)
                .param("pid", projectId)
                .query((rs, n) -> {
                    Map<String, Object> row = new LinkedHashMap<>();
                    row.put("id", rs.getObject("id", UUID.class));
                    row.put("findingId", rs.getObject("finding_id", UUID.class));
                    row.put("title", rs.getString("title"));
                    row.put("modelVersion", rs.getString("model_version"));
                    row.put("predictedCategory", rs.getString("predicted_category"));
                    row.put("priority", rs.getString("priority"));
                    row.put("riskScore", rs.getBigDecimal("risk_score"));
                    row.put("isAnomaly", rs.getBoolean("is_anomaly"));
                    row.put("reasons", Json.read(rs.getString("reasons"), List.class));
                    row.put("disclaimer", rs.getString("disclaimer"));
                    row.put("createdAt", rs.getObject("created_at", java.time.OffsetDateTime.class));
                    return row;
                })
                .list();
    }

    public Map<String, Object> duplicates(AuthenticatedUser actor, String projectId) {
        projectService.require(projectId);
        List<Map<String, Object>> findings = findingRepository.list(UUID.fromString(projectId), null, null);
        if (findings.size() < 2) {
            return Map.of("projectId", projectId, "candidates", List.of(), "disclaimer", DISCLAIMER);
        }
        List<Map<String, Object>> candidates = findings.stream()
                .map(f -> Map.<String, Object>of(
                        "id", f.get("id").toString(),
                        "title", f.get("title"),
                        "text", f.get("title") + ". " + f.get("description")))
                .toList();
        Map<String, Object> result = mlClient.similar(Map.of("candidates", candidates, "threshold", 0.60));
        auditService.record(actor.id(), actor.username(), "ML_DUPLICATES", "project", projectId,
                Map.of("findingsCompared", candidates.size()));
        return result;
    }

    private Map<String, Object> triageMap(Map<String, Object> finding) {
        List<Map<String, Object>> evidence = findingRepository.listEvidence((UUID) finding.get("id"));
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("title", finding.get("title"));
        payload.put("description", finding.get("description"));
        payload.put("category", finding.get("category") == null ? "" : finding.get("category"));
        Object cvss = finding.get("cvssScore");
        payload.put("cvss_score", cvss == null ? null : ((BigDecimal) cvss).doubleValue());
        payload.put("severity", finding.get("severity"));
        payload.put("has_evidence", !evidence.isEmpty());
        payload.put("source", finding.get("source"));
        Map<String, Object> response = mlClient.triage(payload);
        response.putIfAbsent("disclaimer", DISCLAIMER);
        return response;
    }

    private void storePrediction(UUID findingId, Map<String, Object> prediction) {
        Number risk = (Number) prediction.getOrDefault("risk_score", 0);
        jdbc.sql("""
                INSERT INTO ml_prediction (id, finding_id, model_version, predicted_category, priority,
                                           risk_score, is_anomaly, reasons, disclaimer)
                VALUES (:id, :fid, :mv, :cat, :prio, :risk, :anom, CAST(:reasons AS jsonb), :disc)
                """)
                .param("id", UUID.randomUUID())
                .param("fid", findingId)
                .param("mv", String.valueOf(prediction.getOrDefault("model_version", "unknown")))
                .param("cat", String.valueOf(prediction.getOrDefault("predicted_category", "")))
                .param("prio", String.valueOf(prediction.getOrDefault("priority", "")))
                .param("risk", BigDecimal.valueOf(risk.doubleValue()))
                .param("anom", Boolean.TRUE.equals(prediction.get("is_anomaly")))
                .param("reasons", Json.write(prediction.getOrDefault("reasons", List.of())))
                .param("disc", String.valueOf(prediction.getOrDefault("disclaimer", DISCLAIMER)))
                .update();
    }
}
