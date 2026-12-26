package com.sentinelforge.common.http;

import java.util.List;
import java.util.Locale;
import java.util.Map;

public record HttpResult(int status, Map<String, List<String>> headers, String body) {

    public String header(String name) {
        return headers.entrySet().stream()
                .filter(e -> e.getKey() != null && e.getKey().equalsIgnoreCase(name))
                .flatMap(e -> e.getValue().stream())
                .findFirst()
                .orElse(null);
    }

    public List<String> headerValues(String name) {
        return headers.entrySet().stream()
                .filter(e -> e.getKey() != null && e.getKey().equalsIgnoreCase(name))
                .flatMap(e -> e.getValue().stream())
                .toList();
    }

    public boolean hasHeader(String name) {
        String v = header(name);
        return v != null && !v.isBlank();
    }

    public String headerLower(String name) {
        String v = header(name);
        return v == null ? "" : v.toLowerCase(Locale.ROOT);
    }
}
