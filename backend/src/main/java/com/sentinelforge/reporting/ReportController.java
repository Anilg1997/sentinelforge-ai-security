package com.sentinelforge.reporting;

import com.sentinelforge.security.AuthenticatedUser;
import java.util.List;
import java.util.Map;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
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
public class ReportController {

    private final ReportService reportService;

    public ReportController(ReportService reportService) {
        this.reportService = reportService;
    }

    public record GenerateReportRequest(String format, String title) {
    }

    @PostMapping("/projects/{projectId}/reports")
    @PreAuthorize("hasAnyRole('ADMIN','ANALYST')")
    public Map<String, Object> generate(@AuthenticationPrincipal AuthenticatedUser actor,
                                        @PathVariable String projectId,
                                        @RequestBody(required = false) GenerateReportRequest request) {
        return reportService.generate(actor, projectId,
                request == null ? null : request.format(), request == null ? null : request.title());
    }

    @GetMapping("/projects/{projectId}/reports")
    public List<Map<String, Object>> list(@PathVariable String projectId) {
        return reportService.list(projectId);
    }

    @GetMapping("/reports/{id}")
    public Map<String, Object> metadata(@PathVariable String id) {
        Map<String, Object> report = reportService.content(id);
        report.remove("content");
        return report;
    }

    @GetMapping("/reports/{id}/content")
    public ResponseEntity<String> content(@PathVariable String id) {
        Map<String, Object> report = reportService.content(id);
        boolean html = "HTML".equals(report.get("format"));
        return ResponseEntity.ok()
                .contentType(html ? MediaType.TEXT_HTML : MediaType.APPLICATION_JSON)
                .body(String.valueOf(report.get("content")));
    }
}
