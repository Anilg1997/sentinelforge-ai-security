package com.sentinelforge.common.web;

import java.util.Map;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Basic platform information. Used by the frontend and health checks.
 */
@RestController
@RequestMapping("/api/v1/system")
public class SystemController {

    private final String applicationName;
    private final String applicationVersion;

    public SystemController(
            @Value("${info.app.name}") String applicationName,
            @Value("${info.app.version}") String applicationVersion) {
        this.applicationName = applicationName;
        this.applicationVersion = applicationVersion;
    }

    @GetMapping("/info")
    public Map<String, String> info() {
        return Map.of(
                "name", applicationName,
                "version", applicationVersion,
                "status", "UP");
    }
}
