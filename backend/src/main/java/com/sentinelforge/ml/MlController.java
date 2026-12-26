package com.sentinelforge.ml;

import com.sentinelforge.security.AuthenticatedUser;
import java.util.List;
import java.util.Map;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1")
public class MlController {

    private final MlService mlService;
    private final MlClient mlClient;

    public MlController(MlService mlService, MlClient mlClient) {
        this.mlService = mlService;
        this.mlClient = mlClient;
    }

    @PostMapping("/findings/{id}/ml/triage")
    @PreAuthorize("hasAnyRole('ADMIN','ANALYST')")
    public Map<String, Object> triageFinding(@AuthenticationPrincipal AuthenticatedUser actor,
                                             @PathVariable String id) {
        return mlService.triageFinding(actor, id);
    }

    @PostMapping("/projects/{projectId}/ml/triage")
    @PreAuthorize("hasAnyRole('ADMIN','ANALYST')")
    public Map<String, Object> triageProject(@AuthenticationPrincipal AuthenticatedUser actor,
                                             @PathVariable String projectId) {
        return mlService.triageProject(actor, projectId);
    }

    @PostMapping("/projects/{projectId}/ml/duplicates")
    @PreAuthorize("hasAnyRole('ADMIN','ANALYST')")
    public Map<String, Object> duplicates(@AuthenticationPrincipal AuthenticatedUser actor,
                                          @PathVariable String projectId) {
        return mlService.duplicates(actor, projectId);
    }

    @GetMapping("/projects/{projectId}/ml/predictions")
    public List<Map<String, Object>> predictions(@PathVariable String projectId) {
        return mlService.predictions(projectId);
    }

    @GetMapping("/ml/model")
    public Map<String, Object> model() {
        return mlClient.modelInfo();
    }
}
