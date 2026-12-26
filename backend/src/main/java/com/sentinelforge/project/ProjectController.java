package com.sentinelforge.project;

import com.sentinelforge.security.AuthenticatedUser;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.util.List;
import java.util.Map;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/projects")
public class ProjectController {

    private final ProjectService projectService;

    public ProjectController(ProjectService projectService) {
        this.projectService = projectService;
    }

    public record CreateProjectRequest(@NotBlank @Size(max = 200) String name, @Size(max = 4000) String description) {
    }

    public record AddTargetRequest(@NotBlank String type, @NotBlank @Size(max = 500) String value) {
    }

    @PostMapping
    @PreAuthorize("hasAnyRole('ADMIN','ANALYST')")
    public Map<String, Object> create(@AuthenticationPrincipal AuthenticatedUser actor,
                                      @Valid @RequestBody CreateProjectRequest request) {
        return projectService.create(actor, request.name(), request.description());
    }

    @GetMapping
    public List<Map<String, Object>> list() {
        return projectService.list();
    }

    @GetMapping("/{id}")
    public Map<String, Object> get(@PathVariable String id) {
        return projectService.require(id);
    }

    @PostMapping("/{id}/targets")
    @PreAuthorize("hasAnyRole('ADMIN','ANALYST')")
    public Map<String, Object> addTarget(@AuthenticationPrincipal AuthenticatedUser actor,
                                         @PathVariable String id,
                                         @Valid @RequestBody AddTargetRequest request) {
        return projectService.addTarget(actor, id, request.type(), request.value());
    }

    @GetMapping("/{id}/targets")
    public List<Map<String, Object>> listTargets(@PathVariable String id) {
        return projectService.listTargets(id);
    }

    @DeleteMapping("/{id}/targets/{targetId}")
    @PreAuthorize("hasAnyRole('ADMIN','ANALYST')")
    public Map<String, Object> deactivateTarget(@AuthenticationPrincipal AuthenticatedUser actor,
                                                @PathVariable String id, @PathVariable String targetId) {
        projectService.deactivateTarget(actor, id, targetId);
        return Map.of("status", "deactivated");
    }
}
