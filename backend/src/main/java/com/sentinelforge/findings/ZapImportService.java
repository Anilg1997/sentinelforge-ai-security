package com.sentinelforge.findings;

import com.fasterxml.jackson.databind.JsonNode;
import com.sentinelforge.asset.AssetRepository;
import com.sentinelforge.common.audit.AuditService;
import com.sentinelforge.common.error.ApiException;
import com.sentinelforge.common.json.Json;
import com.sentinelforge.project.ProjectService;
import com.sentinelforge.security.AuthenticatedUser;
import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.stereotype.Service;

/**
 * Imports findings from an OWASP ZAP traditional JSON report.
 */
@Service
public class ZapImportService {

    private final FindingRepository findingRepository;
    private final AssetRepository assetRepository;
    private final ProjectService projectService;
    private final AuditService auditService;

    public ZapImportService(FindingRepository findingRepository, AssetRepository assetRepository,
                            ProjectService projectService, AuditService auditService) {
        this.findingRepository = findingRepository;
        this.assetRepository = assetRepository;
        this.projectService = projectService;
        this.auditService = auditService;
    }

    public Map<String, Object> importReport(AuthenticatedUser actor, String projectId, String rawJson) {
        projectService.require(projectId);
        if (rawJson == null || rawJson.isBlank()) {
            throw ApiException.badRequest("ZAP report JSON is required");
        }
        JsonNode root;
        try {
            root = Json.mapper().readTree(rawJson);
        } catch (Exception e) {
            throw ApiException.badRequest("ZAP report is not valid JSON");
        }
        JsonNode sites = root.get("site");
        if (sites == null || !sites.isArray()) {
            throw ApiException.badRequest("Not a ZAP JSON report: missing 'site' array");
        }
        UUID pid = UUID.fromString(projectId);
        int imported = 0;
        int skipped = 0;
        List<Map<String, Object>> created = new ArrayList<>();
        for (JsonNode site : sites) {
            JsonNode alerts = site.get("alerts");
            if (alerts == null || !alerts.isArray()) {
                continue;
            }
            for (JsonNode alert : alerts) {
                String title = alert.path("alert").asText("").trim();
                if (title.isEmpty()) {
                    continue;
                }
                if (findingRepository.existsByTitle(pid, title, "ZAP")) {
                    skipped++;
                    continue;
                }
                String severity = mapRisk(alert.path("riskdesc").asText(alert.path("riskcode").asText("")));
                String description = FindingService.stripHtml(alert.path("desc").asText(""));
                if (description.isBlank()) {
                    description = "Reported by OWASP ZAP.";
                }
                String remediation = FindingService.stripHtml(alert.path("solution").asText(""));
                String cweId = alert.path("cweid").asText("");
                String pluginId = alert.path("pluginid").asText("");
                String category = "OWASP ZAP" + (pluginId.isBlank() ? "" : " plugin " + pluginId)
                        + (cweId.isBlank() || cweId.equals("-1") ? "" : " (CWE-" + cweId + ")");
                BigDecimal cvss = cvssFor(severity);
                UUID assetId = null;
                StringBuilder evidence = new StringBuilder();
                JsonNode instances = alert.get("instances");
                if (instances != null && instances.isArray()) {
                    for (JsonNode inst : instances) {
                        String uri = inst.path("uri").asText("");
                        String method = inst.path("method").asText("");
                        String ev = inst.path("evidence").asText("");
                        if (!uri.isBlank() && assetId == null) {
                            assetId = assetRepository.upsertAsset(pid, "URL", uri, "zap", Map.of("method", method));
                        }
                        if (evidence.length() > 0) {
                            evidence.append('\n');
                        }
                        evidence.append(method).append(' ').append(uri);
                        if (!ev.isBlank()) {
                            evidence.append(" | evidence: ").append(ev);
                        }
                    }
                }
                UUID id = findingRepository.insertFinding(pid, null, assetId, title, description, severity, cvss,
                        category, "ZAP", remediation.isBlank() ? null : remediation);
                if (evidence.length() > 0) {
                    findingRepository.addEvidence(id, "ZAP alert instances", "text/plain",
                            truncate(evidence.toString(), 100_000), "zap");
                }
                imported++;
                Map<String, Object> item = new LinkedHashMap<>();
                item.put("id", id);
                item.put("title", title);
                item.put("severity", severity);
                created.add(item);
            }
        }
        auditService.record(actor.id(), actor.username(), "ZAP_IMPORTED", "project", projectId,
                Map.of("imported", imported, "skippedDuplicate", skipped));
        return Map.of("imported", imported, "skippedDuplicate", skipped, "findings", created);
    }

    static String mapRisk(String riskdesc) {
        String s = riskdesc == null ? "" : riskdesc.toLowerCase();
        if (s.startsWith("high") || s.equals("3")) {
            return "HIGH";
        }
        if (s.startsWith("medium") || s.equals("2")) {
            return "MEDIUM";
        }
        if (s.startsWith("low") || s.equals("1")) {
            return "LOW";
        }
        return "INFO";
    }

    static BigDecimal cvssFor(String severity) {
        return switch (severity) {
            case "CRITICAL" -> new BigDecimal("9.0");
            case "HIGH" -> new BigDecimal("7.5");
            case "MEDIUM" -> new BigDecimal("5.5");
            case "LOW" -> new BigDecimal("3.0");
            default -> new BigDecimal("0.0");
        };
    }

    static String truncate(String text, int max) {
        return text.length() <= max ? text : text.substring(0, max);
    }
}
