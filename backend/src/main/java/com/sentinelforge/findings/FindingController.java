package com.sentinelforge.findings;

import com.sentinelforge.security.AuthenticatedUser;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import java.math.BigDecimal;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1")
public class FindingController {

    private final FindingService findingService;
    private final ZapImportService zapImportService;
    private final BurpImportService burpImportService;

    public FindingController(FindingService findingService, ZapImportService zapImportService,
                             BurpImportService burpImportService) {
        this.findingService = findingService;
        this.zapImportService = zapImportService;
        this.burpImportService = burpImportService;
    }

    public record CreateFindingRequest(@NotBlank String title, @NotBlank String description,
                                       @NotBlank String severity, BigDecimal cvssScore, String category,
                                       UUID assetId, String remediation, String evidence) {
    }

    public record UpdateFindingRequest(String status, String remediation, String severity) {
    }

    public record AddEvidenceRequest(String note, String contentType, @NotBlank String content, String source) {
    }

    @PostMapping("/projects/{projectId}/findings")
    @PreAuthorize("hasAnyRole('ADMIN','ANALYST')")
    public Map<String, Object> create(@AuthenticationPrincipal AuthenticatedUser actor,
                                      @PathVariable String projectId,
                                      @Valid @RequestBody CreateFindingRequest request) {
        return findingService.createManual(actor, projectId, request.title(), request.description(),
                request.severity(), request.cvssScore(), request.category(), request.assetId(),
                request.remediation(), request.evidence());
    }

    @GetMapping("/projects/{projectId}/findings")
    public List<Map<String, Object>> list(@PathVariable String projectId,
                                          @RequestParam(required = false) String severity,
                                          @RequestParam(required = false) String status) {
        return findingService.list(projectId, severity, status);
    }

    @GetMapping("/findings/{id}")
    public Map<String, Object> get(@PathVariable String id) {
        return findingService.require(id);
    }

    @PatchMapping("/findings/{id}")
    @PreAuthorize("hasAnyRole('ADMIN','ANALYST')")
    public Map<String, Object> update(@AuthenticationPrincipal AuthenticatedUser actor, @PathVariable String id,
                                      @RequestBody UpdateFindingRequest request) {
        return findingService.update(actor, id, request.status(), request.remediation(), request.severity());
    }

    @PostMapping("/findings/{id}/evidence")
    @PreAuthorize("hasAnyRole('ADMIN','ANALYST')")
    public Map<String, Object> addEvidence(@AuthenticationPrincipal AuthenticatedUser actor,
                                           @PathVariable String id,
                                           @Valid @RequestBody AddEvidenceRequest request) {
        return findingService.addEvidence(actor, id, request.note(), request.contentType(),
                request.content(), request.source());
    }

    @GetMapping("/findings/{id}/evidence")
    public List<Map<String, Object>> listEvidence(@PathVariable String id) {
        return findingService.listEvidence(id);
    }

    @PostMapping("/projects/{projectId}/imports/zap")
    @PreAuthorize("hasAnyRole('ADMIN','ANALYST')")
    public Map<String, Object> importZap(@AuthenticationPrincipal AuthenticatedUser actor,
                                         @PathVariable String projectId,
                                         @RequestBody String rawJson) {
        return zapImportService.importReport(actor, projectId, rawJson);
    }

    @PostMapping("/projects/{projectId}/imports/burp")
    @PreAuthorize("hasAnyRole('ADMIN','ANALYST')")
    public Map<String, Object> importBurp(@AuthenticationPrincipal AuthenticatedUser actor,
                                          @PathVariable String projectId,
                                          @RequestBody String rawXml) {
        return burpImportService.importReport(actor, projectId, rawXml);
    }
}
