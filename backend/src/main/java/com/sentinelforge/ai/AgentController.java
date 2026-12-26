package com.sentinelforge.ai;

import com.sentinelforge.security.AuthenticatedUser;
import java.util.List;
import java.util.Map;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1")
public class AgentController {

    private final AgentService agentService;

    public AgentController(AgentService agentService) {
        this.agentService = agentService;
    }

    public record RunAgentRequest(String assessmentId, String instruction) {
    }

    @GetMapping("/agents")
    public List<Map<String, Object>> definitions() {
        return agentService.definitions();
    }

    @PostMapping("/projects/{projectId}/agents/{agentName}/run")
    @PreAuthorize("hasAnyRole('ADMIN','ANALYST')")
    public Map<String, Object> run(@AuthenticationPrincipal AuthenticatedUser actor,
                                   @PathVariable String projectId, @PathVariable String agentName,
                                   @RequestBody(required = false) RunAgentRequest request) {
        String assessmentId = request == null ? null : request.assessmentId();
        String instruction = request == null ? null : request.instruction();
        return agentService.run(actor, projectId, agentName, assessmentId, instruction);
    }

    @GetMapping("/projects/{projectId}/agents/runs")
    public List<Map<String, Object>> runs(@PathVariable String projectId) {
        return agentService.runs(projectId);
    }
}
