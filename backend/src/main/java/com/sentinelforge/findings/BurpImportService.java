package com.sentinelforge.findings;

import com.sentinelforge.asset.AssetRepository;
import com.sentinelforge.common.audit.AuditService;
import com.sentinelforge.common.error.ApiException;
import com.sentinelforge.project.ProjectService;
import com.sentinelforge.security.AuthenticatedUser;
import java.io.StringReader;
import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import org.springframework.stereotype.Service;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;
import org.xml.sax.InputSource;

/**
 * Imports findings from a Burp Suite XML report.
 * XML parsing is hardened against XXE and entity expansion.
 */
@Service
public class BurpImportService {

    private final FindingRepository findingRepository;
    private final AssetRepository assetRepository;
    private final ProjectService projectService;
    private final AuditService auditService;

    public BurpImportService(FindingRepository findingRepository, AssetRepository assetRepository,
                             ProjectService projectService, AuditService auditService) {
        this.findingRepository = findingRepository;
        this.assetRepository = assetRepository;
        this.projectService = projectService;
        this.auditService = auditService;
    }

    public Map<String, Object> importReport(AuthenticatedUser actor, String projectId, String rawXml) {
        projectService.require(projectId);
        if (rawXml == null || rawXml.isBlank()) {
            throw ApiException.badRequest("Burp report XML is required");
        }
        Document doc;
        try {
            DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
            factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
            factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
            factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            factory.setXIncludeAware(false);
            factory.setExpandEntityReferences(false);
            doc = factory.newDocumentBuilder().parse(new InputSource(new StringReader(rawXml)));
        } catch (Exception e) {
            throw ApiException.badRequest("Burp report is not valid XML or contains a forbidden DOCTYPE");
        }
        Element root = doc.getDocumentElement();
        if (root == null || !"issues".equalsIgnoreCase(root.getTagName())) {
            throw ApiException.badRequest("Not a Burp XML report: root element must be 'issues'");
        }
        UUID pid = UUID.fromString(projectId);
        NodeList issues = root.getElementsByTagName("issue");
        int imported = 0;
        int skipped = 0;
        List<Map<String, Object>> created = new ArrayList<>();
        for (int i = 0; i < issues.getLength(); i++) {
            Element issue = (Element) issues.item(i);
            String name = text(issue, "name");
            if (name.isBlank()) {
                continue;
            }
            if (findingRepository.existsByTitle(pid, name, "BURP")) {
                skipped++;
                continue;
            }
            String severity = FindingService.normalizeSeverity(text(issue, "severity"));
            if (severity == null) {
                severity = "INFO";
            }
            String host = text(issue, "host");
            String path = text(issue, "path");
            String location = text(issue, "location");
            String detail = text(issue, "issueDetail");
            String background = text(issue, "issueBackground");
            String description = detail.isBlank() ? background : detail;
            if (description.isBlank()) {
                description = "Reported by Burp Suite.";
            }
            String remediation = text(issue, "remediationDetail");
            if (remediation.isBlank()) {
                remediation = text(issue, "remediationBackground");
            }
            String type = text(issue, "type");
            String category = "Burp Suite" + (type.isBlank() ? "" : " type " + type);
            UUID assetId = null;
            if (!host.isBlank()) {
                String url = host + (path.isBlank() ? "" : path);
                assetId = assetRepository.upsertAsset(pid, "URL", url, "burp", Map.of());
            }
            UUID id = findingRepository.insertFinding(pid, null, assetId, name, description, severity,
                    cvssFor(severity), category, "BURP", remediation.isBlank() ? null : remediation);
            StringBuilder evidence = new StringBuilder();
            if (!host.isBlank()) {
                evidence.append(host).append(path);
            }
            if (!location.isBlank()) {
                evidence.append("\nLocation: ").append(location);
            }
            if (!detail.isBlank()) {
                evidence.append("\n").append(detail);
            }
            if (evidence.length() > 0) {
                findingRepository.addEvidence(id, "Burp issue details", "text/plain",
                        evidence.length() > 100_000 ? evidence.substring(0, 100_000) : evidence.toString(), "burp");
            }
            imported++;
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("id", id);
            item.put("title", name);
            item.put("severity", severity);
            created.add(item);
        }
        auditService.record(actor.id(), actor.username(), "BURP_IMPORTED", "project", projectId,
                Map.of("imported", imported, "skippedDuplicate", skipped));
        return Map.of("imported", imported, "skippedDuplicate", skipped, "findings", created);
    }

    private static String text(Element parent, String tag) {
        NodeList nodes = parent.getElementsByTagName(tag);
        if (nodes.getLength() == 0) {
            return "";
        }
        String value = nodes.item(0).getTextContent();
        return value == null ? "" : value.trim();
    }

    private static BigDecimal cvssFor(String severity) {
        return ZapImportService.cvssFor(severity);
    }
}
