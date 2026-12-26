package com.sentinelforge.scope;

import com.sentinelforge.common.error.ApiException;
import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Service;

/**
 * Enforces the testing scope.
 * 1. A target must be registered and active in the project allowlist.
 * 2. By default only loopback and private addresses are allowed.
 * 3. Link-local addresses (cloud metadata endpoints) are always blocked.
 */
@Service
public class ScopeGuard {

    private static final Pattern DOMAIN = Pattern.compile(
            "^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,63}$");
    private static final Pattern IPV4 = Pattern.compile(
            "^((25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)$");

    private final JdbcClient jdbc;
    private final boolean allowExternal;

    public ScopeGuard(JdbcClient jdbc,
                      @Value("${sentinelforge.scope.allow-external:false}") boolean allowExternal) {
        this.jdbc = jdbc;
        this.allowExternal = allowExternal;
    }

    public boolean externalAllowed() {
        return allowExternal;
    }

    /** Validates the format of a target before it is stored in the allowlist. */
    public void validateTargetFormat(String type, String value) {
        if (type == null || value == null || value.isBlank()) {
            throw ApiException.badRequest("target type and value are required");
        }
        String normalizedType = type.toUpperCase(Locale.ROOT);
        String v = value.trim();
        switch (normalizedType) {
            case "URL", "API" -> {
                URI uri = parseUri(v);
                String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
                if (!scheme.equals("http") && !scheme.equals("https")) {
                    throw ApiException.badRequest("URL target must use http or https");
                }
                if (uri.getHost() == null || uri.getHost().isBlank()) {
                    throw ApiException.badRequest("URL target must include a host");
                }
                if (uri.getUserInfo() != null) {
                    throw ApiException.badRequest("URL target must not contain credentials");
                }
            }
            case "DOMAIN" -> {
                if (!DOMAIN.matcher(v.toLowerCase(Locale.ROOT)).matches()) {
                    throw ApiException.badRequest("Invalid domain name");
                }
            }
            case "IP" -> {
                if (!isIpLiteral(v)) {
                    throw ApiException.badRequest("Invalid IP address");
                }
            }
            case "CIDR" -> {
                String[] parts = v.split("/");
                if (parts.length != 2 || !isIpLiteral(parts[0])) {
                    throw ApiException.badRequest("CIDR must look like 10.0.0.0/24");
                }
                try {
                    int prefix = Integer.parseInt(parts[1]);
                    int max = parts[0].contains(":") ? 128 : 32;
                    if (prefix < 0 || prefix > max) {
                        throw ApiException.badRequest("Invalid CIDR prefix");
                    }
                } catch (NumberFormatException e) {
                    throw ApiException.badRequest("Invalid CIDR prefix");
                }
            }
            default -> throw ApiException.badRequest("target type must be URL, API, DOMAIN, IP or CIDR");
        }
    }

    /** Returns the target row if it is active and belongs to the project. */
    public Map<String, Object> requireActiveTarget(String projectId, String targetId) {
        List<Map<String, Object>> rows = jdbc.sql("""
                SELECT id, project_id, target_type, value, active
                FROM authorized_target WHERE id = CAST(:id AS uuid) AND project_id = CAST(:pid AS uuid)
                """)
                .param("id", targetId)
                .param("pid", projectId)
                .query((rs, n) -> Map.<String, Object>of(
                        "id", rs.getObject("id", java.util.UUID.class),
                        "projectId", rs.getObject("project_id", java.util.UUID.class),
                        "type", rs.getString("target_type"),
                        "value", rs.getString("value"),
                        "active", rs.getBoolean("active")))
                .list();
        if (rows.isEmpty()) {
            throw ApiException.notFound("Authorized target not found in this project");
        }
        Map<String, Object> target = rows.get(0);
        if (!Boolean.TRUE.equals(target.get("active"))) {
            throw ApiException.forbidden("Target is not active in the allowlist");
        }
        return target;
    }

    /** Checks a URL against the project allowlist and the address policy. */
    public void assertUrlInScope(String projectId, String url) {
        URI uri;
        try {
            uri = parseUri(url);
        } catch (ApiException e) {
            throw ApiException.forbidden("Target URL is not valid");
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        if (!scheme.equals("http") && !scheme.equals("https")) {
            throw ApiException.forbidden("Only http and https URLs are allowed");
        }
        if (uri.getUserInfo() != null) {
            throw ApiException.forbidden("URLs with credentials are not allowed");
        }
        String host = uri.getHost();
        if (host == null || host.isBlank()) {
            throw ApiException.forbidden("Target URL has no host");
        }
        String lowerHost = host.toLowerCase(Locale.ROOT);
        int port = uri.getPort();

        List<Map<String, Object>> targets = jdbc.sql("""
                SELECT target_type, value FROM authorized_target
                WHERE project_id = CAST(:pid AS uuid) AND active = TRUE
                """)
                .param("pid", projectId)
                .query((rs, n) -> Map.<String, Object>of(
                        "type", rs.getString("target_type"), "value", rs.getString("value")))
                .list();

        boolean matched = targets.stream().anyMatch(t -> targetMatches(t, lowerHost, port));
        if (!matched) {
            throw ApiException.forbidden("Target is not in the project allowlist");
        }
        assertAddressPolicy(lowerHost);
    }

    private boolean targetMatches(Map<String, Object> target, String host, int port) {
        String type = (String) target.get("type");
        String value = ((String) target.get("value")).trim();
        return switch (type) {
            case "DOMAIN" -> host.equals(value.toLowerCase(Locale.ROOT))
                    || host.endsWith("." + value.toLowerCase(Locale.ROOT));
            case "URL", "API" -> {
                URI t = parseUri(value);
                String th = t.getHost() == null ? "" : t.getHost().toLowerCase(Locale.ROOT);
                int tp = effectivePort(t);
                yield host.equals(th) && (port == -1 || port == tp);
            }
            case "IP" -> host.equals(value);
            case "CIDR" -> cidrContains(value, host);
            default -> false;
        };
    }

    /** Blocks link-local addresses and, unless enabled, public addresses. */
    public void assertAddressPolicy(String host) {
        InetAddress[] addresses;
        try {
            addresses = InetAddress.getAllByName(host);
        } catch (UnknownHostException e) {
            throw ApiException.forbidden("Target host cannot be resolved");
        }
        for (InetAddress address : addresses) {
            if (isAlwaysBlocked(address)) {
                throw ApiException.forbidden("Target address is blocked by policy");
            }
            if (!allowExternal && !isPrivateOrLoopback(address)) {
                throw ApiException.forbidden(
                        "External target blocked by default policy. Use a localhost/private target, "
                                + "or enable external scope explicitly.");
            }
        }
    }

    private static boolean isAlwaysBlocked(InetAddress a) {
        return a.isLinkLocalAddress() || a.isMulticastAddress() || a.isAnyLocalAddress();
    }

    private static boolean isPrivateOrLoopback(InetAddress a) {
        if (a.isLoopbackAddress() || a.isSiteLocalAddress()) {
            return true;
        }
        byte[] b = a.getAddress();
        // IPv6 unique local addresses fc00::/7
        return b.length == 16 && (b[0] & 0xFE) == 0xFC;
    }

    private static String hostOf(String type, String value) {
        if ("URL".equals(type) || "API".equals(type)) {
            URI uri = parseUri(value);
            return uri.getHost() == null ? "" : uri.getHost().toLowerCase(Locale.ROOT);
        }
        return value.toLowerCase(Locale.ROOT);
    }

    public String targetHost(String type, String value) {
        return hostOf(type, value);
    }

    private static int effectivePort(URI uri) {
        if (uri.getPort() != -1) {
            return uri.getPort();
        }
        return "https".equalsIgnoreCase(uri.getScheme()) ? 443 : 80;
    }

    private static URI parseUri(String value) {
        try {
            URI uri = URI.create(value.trim());
            if (uri.getHost() == null) {
                throw new IllegalArgumentException("no host");
            }
            return uri;
        } catch (Exception e) {
            throw ApiException.badRequest("Invalid URL");
        }
    }

    private static boolean isIpLiteral(String value) {
        if (IPV4.matcher(value).matches()) {
            return true;
        }
        if (!value.contains(":")) {
            return false;
        }
        try {
            // InetAddress accepts IPv6 literals only; guard against hostnames.
            return InetAddress.getByName("[" + value + "]") != null;
        } catch (Exception e) {
            return false;
        }
    }

    private static boolean cidrContains(String cidr, String host) {
        try {
            String[] parts = cidr.split("/");
            InetAddress network = InetAddress.getByName(parts[0]);
            InetAddress candidate = InetAddress.getByName(host);
            byte[] n = network.getAddress();
            byte[] c = candidate.getAddress();
            if (n.length != c.length) {
                return false;
            }
            int prefix = Integer.parseInt(parts[1]);
            for (int i = 0; i < prefix; i++) {
                int bit = 1 << (7 - (i % 8));
                if ((n[i / 8] & bit) != (c[i / 8] & bit)) {
                    return false;
                }
            }
            return true;
        } catch (Exception e) {
            return false;
        }
    }
}
