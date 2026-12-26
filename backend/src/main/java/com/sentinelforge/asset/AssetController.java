package com.sentinelforge.asset;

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
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/projects/{projectId}")
public class AssetController {

    private final AssetService assetService;
    private final OpenApiImportService openApiImportService;

    public AssetController(AssetService assetService, OpenApiImportService openApiImportService) {
        this.assetService = assetService;
        this.openApiImportService = openApiImportService;
    }

    public record AddAssetRequest(@NotBlank String type, @NotBlank String value, String source,
                                  Map<String, Object> metadata) {
    }

    @PostMapping("/assets")
    @PreAuthorize("hasAnyRole('ADMIN','ANALYST')")
    public Map<String, Object> addAsset(@AuthenticationPrincipal AuthenticatedUser actor,
                                        @PathVariable String projectId,
                                        @Valid @RequestBody AddAssetRequest request) {
        return assetService.addManual(actor, projectId, request.type(), request.value(), request.source(),
                request.metadata());
    }

    @GetMapping("/assets")
    public List<Map<String, Object>> listAssets(@PathVariable String projectId,
                                                @RequestParam(required = false) String type) {
        return assetService.listAssets(projectId, type);
    }

    @GetMapping("/endpoints")
    public List<Map<String, Object>> listEndpoints(@PathVariable String projectId) {
        return assetService.listEndpoints(projectId);
    }

    @GetMapping("/assets/relations")
    public List<Map<String, Object>> listRelations(@PathVariable String projectId) {
        return assetService.listRelations(projectId);
    }

    @PostMapping("/openapi")
    @PreAuthorize("hasAnyRole('ADMIN','ANALYST')")
    public Map<String, Object> importOpenApi(@AuthenticationPrincipal AuthenticatedUser actor,
                                             @PathVariable String projectId,
                                             @RequestBody String spec) {
        return openApiImportService.importSpec(actor, projectId, spec);
    }
}
