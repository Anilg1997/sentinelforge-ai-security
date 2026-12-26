package com.sentinelforge.ai;

import com.sentinelforge.assessment.AssessmentRepository;
import com.sentinelforge.assessment.AssessmentService;
import com.sentinelforge.common.audit.AuditService;
import com.sentinelforge.common.error.ApiException;
import com.sentinelforge.common.json.Json;
import com.sentinelforge.findings.FindingRepository;
import com.sentinelforge.project.ProjectService;
import com.sentinelforge.security.AuthenticatedUser;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;

/**
 * Specialist AI agents with limited tool permissions.
 * - Each agent can use only its declared tools.
 * - Active tools (scans, OSINT collection) need an APPROVED assessment.
 * - Every tool call and agent run is written to the audit log.
 * - When no LLM is configured, the agent returns a deterministic summary derived from tool output
 *   and marks llmUsed=false.
 */
@Service
public class AgentService {

    public enum Tool {
        LIST_ASSETS, LIST_ENDPOINTS, LIST_FINDINGS, LIST_ASSESSMENTS, LIST_PREDICTIONS,
        RUN_WEB_ASSESSMENT, RUN_API_ASSESSMENT, RUN_OSINT
    }

    public record AgentDefinition(String name, String purpose, Set<Tool> tools, Set<Tool> activeTools,
                                  String assessmentTypeRequired) {
    }

    private static final Map<String, AgentDefinition> AGENTS = new LinkedHashMap<>();

    static {
        add(new AgentDefinition("RECONNAISSANCE", "Maps assets and endpoints. Can start an approved OSINT collection.",
                Set.of(Tool.LIST_ASSETS, Tool.LIST_ENDPOINTS, Tool.LIST_ASSESSMENTS, Tool.RUN_OSINT),
                Set.of(Tool.RUN_OSINT), "OSINT"));
        add(new AgentDefinition("WEB_SECURITY_ANALYST",
                "Reviews web findings and headers. Can run an approved web assessment.",
                Set.of(Tool.LIST_FINDINGS, Tool.LIST_ASSETS, Tool.LIST_ASSESSMENTS, Tool.RUN_WEB_ASSESSMENT),
                Set.of(Tool.RUN_WEB_ASSESSMENT), "WEB"));
        add(new AgentDefinition("API_SECURITY_ANALYST",
                "Reviews API endpoints and findings. Can run an approved API assessment.",
                Set.of(Tool.LIST_FINDINGS, Tool.LIST_ENDPOINTS, Tool.LIST_ASSESSMENTS, Tool.RUN_API_ASSESSMENT),
                Set.of(Tool.RUN_API_ASSESSMENT), "API"));
        add(new AgentDefinition("OSINT_ANALYST", "Summarizes OSINT intelligence. Can run an approved OSINT collection.",
                Set.of(Tool.LIST_ASSETS, Tool.LIST_ASSESSMENTS, Tool.RUN_OSINT),
                Set.of(Tool.RUN_OSINT), "OSINT"));
        add(new AgentDefinition("VULNERABILITY_TRIAGE",
                "Summarizes findings and ML estimates. Read-only. Does not run scans.",
                Set.of(Tool.LIST_FINDINGS, Tool.LIST_PREDICTIONS), Set.of(), null));
        add(new AgentDefinition("REMEDIATION_ASSISTANT",
                "Drafts remediation guidance from open findings. Read-only.",
                Set.of(Tool.LIST_FINDINGS, Tool.LIST_ASSESSMENTS), Set.of(), null));
        add(new AgentDefinition("REPORT_GENERATION",
                "Collects project data for report drafting. Read-only.",
                Set.of(Tool.LIST_FINDINGS, Tool.LIST_ASSETS, Tool.LIST_ENDPOINTS, Tool.LIST_ASSESSMENTS),
                Set.of(), null));
    }

    private static void add(AgentDefinition def) {
        AGENTS.put(def.name(), def);
    }

    private final ProjectService projectService;
    private final AssessmentService assessmentService;
    private final AssessmentRepository assessmentRepository;
    private final FindingRepository findingRepository;
    private final com.sentinelforge.asset.AssetRepository assetRepository;
    private final com.sentinelforge.ml.MlService mlService;
    private final OllamaClient ollamaClient;
    private final AuditService auditService;
    private final JdbcClient jdbc;

    public AgentService(ProjectService projectService, AssessmentService assessmentService,
                        AssessmentRepository assessmentRepository, FindingRepository findingRepository,
                        com.sentinelforge.asset.AssetRepository assetRepository,
                        com.sentinelforge.ml.MlService mlService, OllamaClient ollamaClient,
                        AuditService auditService, JdbcClient jdbc) {
        this.projectService = projectService;
        this.assessmentService = assessmentService;
        this.assessmentRepository = assessmentRepository;
        this.findingRepository = findingRepository;
        this.assetRepository = assetRepository;
        this.mlService = mlService;
        this.ollamaClient = ollamaClient;
        this.auditService = auditService;
        this.jdbc = jdbc;
    }

    public List<Map<String, Object>> definitions() {
        return AGENTS.values().stream().map(def -> {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("name", def.name());
            m.put("purpose", def.purpose());
            m.put("tools", def.tools());
            m.put("activeTools", def.activeTools());
            m.put("requiresApprovedAssessmentForActiveTools", !def.activeTools().isEmpty());
            return m;
        }).toList();
    }

    public Map<String, Object> run(AuthenticatedUser actor, String projectId, String agentName,
                                   String assessmentId, String instruction) {
        String key = agentName == null ? "" : agentName.trim().toUpperCase(Locale.ROOT).replace('-', '_');
        AgentDefinition def = AGENTS.get(key);
        if (def == null) {
            throw ApiException.badRequest("Unknown agent. Available agents: " + AGENTS.keySet());
        }
        projectService.require(projectId);
        UUID pid = UUID.fromString(projectId);
        List<String> toolsUsed = new ArrayList<>();
        Map<String, Object> context = new LinkedHashMap<>();
        List<String> notes = new ArrayList<>();

        // Read-only tools
        if (def.tools().contains(Tool.LIST_ASSETS)) {
            List<Map<String, Object>> assets = assetRepository.listAssets(projectId, null);
            context.put("assets", assets.stream().limit(100).map(a ->
                    Map.of("type", a.get("type"), "value", a.get("value"), "source", a.get("source"))).toList());
            auditTool(actor, projectId, key, Tool.LIST_ASSETS, Map.of("count", assets.size()));
            toolsUsed.add(Tool.LIST_ASSETS.name());
        }
        if (def.tools().contains(Tool.LIST_ENDPOINTS)) {
            List<Map<String, Object>> endpoints = assetRepository.listEndpoints(projectId);
            context.put("endpoints", endpoints.stream().limit(100).map(e ->
                    Map.of("method", e.get("method"), "path", e.get("path"),
                            "authRequired", e.get("authRequired"))).toList());
            auditTool(actor, projectId, key, Tool.LIST_ENDPOINTS, Map.of("count", endpoints.size()));
            toolsUsed.add(Tool.LIST_ENDPOINTS.name());
        }
        if (def.tools().contains(Tool.LIST_FINDINGS)) {
            List<Map<String, Object>> findings = findingRepository.list(pid, null, null);
            context.put("findings", findings.stream().limit(100).map(f -> {
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("title", f.get("title"));
                m.put("severity", f.get("severity"));
                m.put("status", f.get("status"));
                m.put("category", f.get("category"));
                m.put("source", f.get("source"));
                m.put("remediation", f.get("remediation"));
                return m;
            }).toList());
            auditTool(actor, projectId, key, Tool.LIST_FINDINGS, Map.of("count", findings.size()));
            toolsUsed.add(Tool.LIST_FINDINGS.name());
        }
        if (def.tools().contains(Tool.LIST_ASSESSMENTS)) {
            List<Map<String, Object>> assessments = assessmentRepository.listByProject(pid);
            context.put("assessments", assessments.stream().limit(30).map(a -> {
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("type", a.get("type"));
                m.put("status", a.get("status"));
                m.put("createdAt", String.valueOf(a.get("createdAt")));
                return m;
            }).toList());
            auditTool(actor, projectId, key, Tool.LIST_ASSESSMENTS, Map.of("count", assessments.size()));
            toolsUsed.add(Tool.LIST_ASSESSMENTS.name());
        }
        if (def.tools().contains(Tool.LIST_PREDICTIONS)) {
            List<Map<String, Object>> predictions = mlService.predictions(projectId);
            context.put("mlPredictions", predictions.stream().limit(50).map(p ->
                    Map.of("title", p.get("title"), "priority", p.get("priority"),
                            "riskScore", p.get("riskScore"))).toList());
            auditTool(actor, projectId, key, Tool.LIST_PREDICTIONS, Map.of("count", predictions.size()));
            toolsUsed.add(Tool.LIST_PREDICTIONS.name());
        }

        // Active tools: need an approved assessment of the matching type
        if (!def.activeTools().isEmpty() && assessmentId != null && !assessmentId.isBlank()) {
            Map<String, Object> assessment = assessmentRepository.require(
                    ProjectService.parseUuid(assessmentId, "assessment"));
            if (!projectId.equals(String.valueOf(assessment.get("projectId")))) {
                throw ApiException.forbidden("Assessment does not belong to this project");
            }
            if (!def.assessmentTypeRequired().equals(assessment.get("type"))) {
                throw ApiException.forbidden("Agent " + key + " can only use " + def.assessmentTypeRequired()
                        + " assessments");
            }
            if (!"APPROVED".equals(assessment.get("status"))) {
                throw ApiException.forbidden("Active tools need an APPROVED assessment. Human approval is required.");
            }
            Tool activeTool = switch (def.assessmentTypeRequired()) {
                case "WEB" -> Tool.RUN_WEB_ASSESSMENT;
                case "API" -> Tool.RUN_API_ASSESSMENT;
                default -> Tool.RUN_OSINT;
            };
            if (!def.tools().contains(activeTool)) {
                throw ApiException.forbidden("Tool " + activeTool + " is not allowed for agent " + key);
            }
            auditTool(actor, projectId, key, activeTool, Map.of("assessmentId", assessmentId));
            Map<String, Object> result = assessmentService.run(actor, assessmentId);
            toolsUsed.add(activeTool.name());
            context.put("assessmentResult", Map.of("status", String.valueOf(result.get("status")),
                    "summary", result.get("summary") == null ? Map.of() : result.get("summary"),
                    "errorMessage", result.get("errorMessage") == null ? "" : result.get("errorMessage")));
        } else if (!def.activeTools().isEmpty()) {
            notes.add("No assessmentId given. Active tools were not used. Request and approve an assessment, "
                    + "then run the agent again with its id.");
        }

        String contextJson = Json.write(context);
        String systemPrompt = "You are the " + key + " security specialist in SentinelForge AI Security. "
                + "Use only the provided context. Do not invent facts. ML predictions are estimates, not proof. "
                + "Active testing needs human approval. Reply in short, clear sections.";
        String userPrompt = (instruction == null || instruction.isBlank() ? "Summarize the context." : instruction)
                + "\n\nContext (JSON):\n" + contextJson;

        Optional<String> llmAnswer = ollamaClient.enabled() ? ollamaClient.chat(systemPrompt, userPrompt)
                : Optional.empty();
        boolean llmUsed = llmAnswer.isPresent();
        String output = llmAnswer.orElseGet(() -> deterministicSummary(key, context, notes, instruction));

        UUID runId = UUID.randomUUID();
        String inputSummary = truncate((instruction == null || instruction.isBlank()
                ? "Default summary request" : instruction), 500);
        jdbc.sql("""
                INSERT INTO agent_run (id, project_id, agent_name, status, input_summary, output, tools_used, llm_used)
                VALUES (:id, :pid, :agent, 'COMPLETED', :input, :output, CAST(:tools AS jsonb), :llm)
                """)
                .param("id", runId).param("pid", pid).param("agent", key).param("input", inputSummary)
                .param("output", output).param("tools", Json.write(toolsUsed)).param("llm", llmUsed).update();
        auditService.record(actor.id(), actor.username(), "AGENT_RUN", "agent_run", runId.toString(),
                Map.of("agent", key, "toolsUsed", toolsUsed, "llmUsed", llmUsed));

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("id", runId);
        result.put("projectId", projectId);
        result.put("agent", key);
        result.put("status", "COMPLETED");
        result.put("toolsUsed", toolsUsed);
        result.put("llmUsed", llmUsed);
        result.put("output", output);
        result.put("notes", notes);
        return result;
    }

    public List<Map<String, Object>> runs(String projectId) {
        projectService.require(projectId);
        return jdbc.sql("""
                SELECT id, agent_name, status, input_summary, output, tools_used, llm_used, created_at
                FROM agent_run WHERE project_id = CAST(:pid AS uuid) ORDER BY created_at DESC LIMIT 100
                """)
                .param("pid", projectId)
                .query((rs, n) -> {
                    Map<String, Object> m = new LinkedHashMap<>();
                    m.put("id", rs.getObject("id", UUID.class));
                    m.put("agent", rs.getString("agent_name"));
                    m.put("status", rs.getString("status"));
                    m.put("inputSummary", rs.getString("input_summary"));
                    m.put("output", rs.getString("output"));
                    m.put("toolsUsed", Json.read(rs.getString("tools_used"), List.class));
                    m.put("llmUsed", rs.getBoolean("llm_used"));
                    m.put("createdAt", rs.getObject("created_at", java.time.OffsetDateTime.class));
                    return m;
                }).list();
    }

    private void auditTool(AuthenticatedUser actor, String projectId, String agent, Tool tool,
                           Map<String, Object> details) {
        Map<String, Object> merged = new LinkedHashMap<>(details);
        merged.put("agent", agent);
        merged.put("tool", tool.name());
        auditService.record(actor.id(), actor.username(), "AGENT_TOOL_USED", "project", projectId, merged);
    }

    private static String deterministicSummary(String agent, Map<String, Object> context, List<String> notes,
                                               String instruction) {
        StringBuilder sb = new StringBuilder();
        sb.append("Deterministic summary (no LLM used). Agent: ").append(agent).append("\n");
        if (instruction != null && !instruction.isBlank()) {
            sb.append("Request: ").append(instruction).append("\n");
        }
        if (context.containsKey("assets")) {
            sb.append("Assets in scope: ").append(((List<?>) context.get("assets")).size()).append("\n");
        }
        if (context.containsKey("endpoints")) {
            sb.append("Endpoints in inventory: ").append(((List<?>) context.get("endpoints")).size()).append("\n");
        }
        if (context.containsKey("findings")) {
            List<?> findings = (List<?>) context.get("findings");
            sb.append("Findings recorded: ").append(findings.size()).append("\n");
            Map<String, Integer> bySeverity = new LinkedHashMap<>();
            for (Object o : findings) {
                if (o instanceof Map<?, ?> f) {
                    bySeverity.merge(String.valueOf(f.get("severity")), 1, Integer::sum);
                }
            }
            sb.append("Findings by severity: ").append(bySeverity).append("\n");
        }
        if (context.containsKey("mlPredictions")) {
            sb.append("ML estimates stored: ").append(((List<?>) context.get("mlPredictions")).size())
                    .append(" (estimates only, not proof).\n");
        }
        if (context.containsKey("assessmentResult")) {
            sb.append("Assessment result: ").append(context.get("assessmentResult")).append("\n");
        }
        for (String note : notes) {
            sb.append("Note: ").append(note).append("\n");
        }
        sb.append("All tool calls are recorded in the audit log.");
        return sb.toString();
    }

    private static String truncate(String text, int max) {
        return text.length() <= max ? text : text.substring(0, max);
    }
}
