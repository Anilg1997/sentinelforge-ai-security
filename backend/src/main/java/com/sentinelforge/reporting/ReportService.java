package com.sentinelforge.reporting;

import com.sentinelforge.asset.AssetRepository;
import com.sentinelforge.assessment.AssessmentRepository;
import com.sentinelforge.common.audit.AuditService;
import com.sentinelforge.common.error.ApiException;
import com.sentinelforge.common.json.Json;
import com.sentinelforge.findings.FindingRepository;
import com.sentinelforge.project.ProjectService;
import com.sentinelforge.security.AuthenticatedUser;
import java.time.OffsetDateTime;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;

@Service
public class ReportService {

    private final JdbcClient jdbc;
    private final ProjectService projectService;
    private final AssetRepository assetRepository;
    private final FindingRepository findingRepository;
    private final AssessmentRepository assessmentRepository;
    private final AuditService auditService;

    public ReportService(JdbcClient jdbc, ProjectService projectService, AssetRepository assetRepository,
                         FindingRepository findingRepository, AssessmentRepository assessmentRepository,
                         AuditService auditService) {
        this.jdbc = jdbc;
        this.projectService = projectService;
        this.assetRepository = assetRepository;
        this.findingRepository = findingRepository;
        this.assessmentRepository = assessmentRepository;
        this.auditService = auditService;
    }

    public Map<String, Object> generate(AuthenticatedUser actor, String projectId, String format, String title) {
        Map<String, Object> project = projectService.require(projectId);
        UUID pid = UUID.fromString(projectId);
        String fmt = format == null || format.isBlank() ? "JSON" : format.trim().toUpperCase();
        if (!fmt.equals("JSON") && !fmt.equals("HTML")) {
            throw ApiException.badRequest("format must be JSON or HTML");
        }
        String reportTitle = title == null || title.isBlank()
                ? "Security Assessment Report - " + project.get("name") : title.trim();

        List<Map<String, Object>> findings = findingRepository.list(pid, null, null);
        Map<String, Object> content = new LinkedHashMap<>();
        content.put("title", reportTitle);
        content.put("generatedAt", OffsetDateTime.now().toString());
        content.put("generatedBy", actor.username());
        content.put("project", Map.of("id", project.get("id").toString(), "name", String.valueOf(project.get("name")),
                "description", project.get("description") == null ? "" : project.get("description")));
        content.put("assets", assetRepository.listAssets(projectId, null));
        content.put("endpoints", assetRepository.listEndpoints(projectId));
        content.put("relations", assetRepository.listRelations(projectId));
        content.put("assessments", assessmentRepository.listByProject(pid));
        content.put("findings", findings);
        content.put("disclaimer", "Findings depend on the checks that were run. Absence of a finding is not proof "
                + "that no vulnerability exists. ML predictions are estimates, not proof.");

        String stored = fmt.equals("JSON") ? Json.write(content) : toHtml(content);
        UUID id = UUID.randomUUID();
        jdbc.sql("""
                INSERT INTO report (id, project_id, title, format, content, generated_by)
                VALUES (:id, :pid, :title, :fmt, :content, :by)
                """)
                .param("id", id).param("pid", pid).param("title", reportTitle).param("fmt", fmt)
                .param("content", stored).param("by", actor.id()).update();
        auditService.record(actor.id(), actor.username(), "REPORT_GENERATED", "report", id.toString(),
                Map.of("projectId", projectId, "format", fmt, "findings", findings.size()));
        return Map.of("id", id, "projectId", projectId, "title", reportTitle, "format", fmt,
                "findingsIncluded", findings.size(), "createdAt", OffsetDateTime.now().toString());
    }

    public List<Map<String, Object>> list(String projectId) {
        projectService.require(projectId);
        return jdbc.sql("""
                SELECT r.id, r.title, r.format, r.created_at, u.username AS generated_by
                FROM report r JOIN app_user u ON u.id = r.generated_by
                WHERE r.project_id = CAST(:pid AS uuid) ORDER BY r.created_at DESC
                """)
                .param("pid", projectId)
                .query((rs, n) -> Map.<String, Object>of(
                        "id", rs.getObject("id", UUID.class),
                        "title", rs.getString("title"),
                        "format", rs.getString("format"),
                        "generatedBy", rs.getString("generated_by"),
                        "createdAt", rs.getObject("created_at", OffsetDateTime.class))).list();
    }

    public Map<String, Object> content(String reportId) {
        UUID id = ProjectService.parseUuid(reportId, "report");
        return jdbc.sql("SELECT id, project_id, title, format, content, created_at FROM report WHERE id = :id")
                .param("id", id)
                .query((rs, n) -> {
                    Map<String, Object> m = new LinkedHashMap<>();
                    m.put("id", rs.getObject("id", UUID.class));
                    m.put("projectId", rs.getObject("project_id", UUID.class));
                    m.put("title", rs.getString("title"));
                    m.put("format", rs.getString("format"));
                    m.put("content", rs.getString("content"));
                    m.put("createdAt", rs.getObject("created_at", OffsetDateTime.class));
                    return m;
                })
                .optional().orElseThrow(() -> ApiException.notFound("Report not found"));
    }

    @SuppressWarnings("unchecked")
    private static String toHtml(Map<String, Object> content) {
        StringBuilder sb = new StringBuilder();
        sb.append("<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>")
                .append(esc(String.valueOf(content.get("title"))))
                .append("</title><style>body{font-family:system-ui,sans-serif;margin:2rem;color:#1b1f24}")
                .append("table{border-collapse:collapse;width:100%;margin:1rem 0}")
                .append("th,td{border:1px solid #ccd;padding:.4rem .6rem;text-align:left;vertical-align:top}")
                .append("th{background:#f2f4f8}h1,h2{color:#123}h3{margin-bottom:.2rem}")
                .append(".sev-CRITICAL{color:#8b0000;font-weight:700}.sev-HIGH{color:#c0392b;font-weight:700}")
                .append(".note{background:#fff8e1;padding:.7rem;border-left:4px solid #e0a800}</style></head><body>");
        sb.append("<h1>").append(esc(String.valueOf(content.get("title")))).append("</h1>");
        Map<String, Object> project = (Map<String, Object>) content.get("project");
        sb.append("<p><strong>Project:</strong> ").append(esc(String.valueOf(project.get("name"))))
                .append("<br><strong>Generated:</strong> ").append(esc(String.valueOf(content.get("generatedAt"))))
                .append(" by ").append(esc(String.valueOf(content.get("generatedBy")))).append("</p>");
        List<Map<String, Object>> findings = (List<Map<String, Object>>) content.get("findings");
        sb.append("<h2>Findings (").append(findings.size()).append(")</h2>");
        if (findings.isEmpty()) {
            sb.append("<p>No findings were recorded.</p>");
        } else {
            sb.append("<table><tr><th>Severity</th><th>Title</th><th>Category</th><th>Source</th><th>Status</th>")
                    .append("<th>Remediation</th></tr>");
            for (Map<String, Object> f : findings) {
                String sev = String.valueOf(f.get("severity"));
                sb.append("<tr><td class=\"sev-").append(esc(sev)).append("\">").append(esc(sev)).append("</td><td>")
                        .append(esc(String.valueOf(f.get("title")))).append("</td><td>")
                        .append(esc(String.valueOf(f.get("category") == null ? "" : f.get("category"))))
                        .append("</td><td>").append(esc(String.valueOf(f.get("source")))).append("</td><td>")
                        .append(esc(String.valueOf(f.get("status")))).append("</td><td>")
                        .append(esc(String.valueOf(f.get("remediation") == null ? "" : f.get("remediation"))))
                        .append("</td></tr>");
            }
            sb.append("</table>");
        }
        List<Map<String, Object>> assets = (List<Map<String, Object>>) content.get("assets");
        sb.append("<h2>Assets (").append(assets.size()).append(")</h2><table><tr><th>Type</th><th>Value</th>")
                .append("<th>Source</th></tr>");
        for (Map<String, Object> a : assets) {
            sb.append("<tr><td>").append(esc(String.valueOf(a.get("type")))).append("</td><td>")
                    .append(esc(String.valueOf(a.get("value")))).append("</td><td>")
                    .append(esc(String.valueOf(a.get("source")))).append("</td></tr>");
        }
        sb.append("</table>");
        sb.append("<p class=\"note\">").append(esc(String.valueOf(content.get("disclaimer")))).append("</p>");
        sb.append("</body></html>");
        return sb.toString();
    }

    private static String esc(String s) {
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                .replace("\"", "&quot;").replace("'", "&#39;");
    }
}
