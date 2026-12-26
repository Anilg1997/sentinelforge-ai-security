package com.sentinelforge.osint;

import com.sentinelforge.project.ProjectService;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Read-only OSINT intelligence view. Collection itself runs through the approved assessment flow.
 */
@RestController
@RequestMapping("/api/v1/projects/{projectId}/osint")
public class OsintController {

    private final com.sentinelforge.asset.AssetRepository assetRepository;
    private final ProjectService projectService;

    public OsintController(com.sentinelforge.asset.AssetRepository assetRepository, ProjectService projectService) {
        this.assetRepository = assetRepository;
        this.projectService = projectService;
    }

    @GetMapping("/summary")
    public Map<String, Object> summary(@PathVariable String projectId) {
        projectService.require(projectId);
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("domains", assetRepository.listAssets(projectId, "DOMAIN"));
        result.put("subdomains", assetRepository.listAssets(projectId, "SUBDOMAIN"));
        result.put("ips", assetRepository.listAssets(projectId, "IP"));
        result.put("technologies", assetRepository.listAssets(projectId, "TECHNOLOGY"));
        result.put("relations", assetRepository.listRelations(projectId));
        return result;
    }
}
