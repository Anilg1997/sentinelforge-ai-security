package com.sentinelforge.assessment;

import com.sentinelforge.security.AuthenticatedUser;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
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
public class AssessmentController {

    private final AssessmentService assessmentService;

    public AssessmentController(AssessmentService assessmentService) {
        this.assessmentService = assessmentService;
    }

    public record RequestAssessment(@NotBlank String type, @NotBlank String targetId) {
    }

    @PostMapping("/projects/{projectId}/assessments")
    @PreAuthorize("hasAnyRole('ADMIN','ANALYST')")
    public Map<String, Object> request(@AuthenticationPrincipal AuthenticatedUser actor,
                                       @PathVariable String projectId,
                                       @Valid @RequestBody RequestAssessment request) {
        return assessmentService.request(actor, projectId, request.type(), request.targetId());
    }

    @GetMapping("/projects/{projectId}/assessments")
    public List<Map<String, Object>> list(@PathVariable String projectId) {
        return assessmentService.list(projectId);
    }

    @GetMapping("/assessments/{id}")
    public Map<String, Object> get(@PathVariable String id) {
        return assessmentService.get(id);
    }

    @PostMapping("/assessments/{id}/approve")
    @PreAuthorize("hasRole('ADMIN')")
    public Map<String, Object> approve(@AuthenticationPrincipal AuthenticatedUser actor, @PathVariable String id) {
        return assessmentService.approve(actor, id);
    }

    @PostMapping("/assessments/{id}/reject")
    @PreAuthorize("hasRole('ADMIN')")
    public Map<String, Object> reject(@AuthenticationPrincipal AuthenticatedUser actor, @PathVariable String id) {
        return assessmentService.reject(actor, id);
    }

    @PostMapping("/assessments/{id}/run")
    @PreAuthorize("hasAnyRole('ADMIN','ANALYST')")
    public Map<String, Object> run(@AuthenticationPrincipal AuthenticatedUser actor, @PathVariable String id) {
        return assessmentService.run(actor, id);
    }
}
