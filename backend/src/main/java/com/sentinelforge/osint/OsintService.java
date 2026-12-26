package com.sentinelforge.osint;

import com.fasterxml.jackson.databind.JsonNode;
import com.sentinelforge.asset.AssetRepository;
import com.sentinelforge.common.http.HttpResult;
import com.sentinelforge.common.http.OutboundHttpClient;
import com.sentinelforge.common.json.Json;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.springframework.stereotype.Service;

/**
 * Passive OSINT collection for an approved, allowlisted domain.
 * Sources: DNS records, certificate transparency (crt.sh), public page headers and HTML.
 * Every asset records its source in asset.source.
 */
@Service
public class OsintService {

    private static final Pattern SUBDOMAIN = Pattern.compile(
            "^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\\.)+[a-z0-9-]{2,63}$");
    private static final Pattern META_GENERATOR = Pattern.compile(
            "(?i)<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']+)[\"']");
    private static final Pattern SCRIPT_SRC = Pattern.compile("(?i)<script[^>]+src=[\"']([^\"']+)[\"']");
    private static final int MAX_SUBDOMAINS = 500;

    private final DnsLookup dnsLookup;
    private final OutboundHttpClient http;
    private final AssetRepository assetRepository;

    public OsintService(DnsLookup dnsLookup, OutboundHttpClient http, AssetRepository assetRepository) {
        this.dnsLookup = dnsLookup;
        this.http = http;
        this.assetRepository = assetRepository;
    }

    public Map<String, Object> collect(String projectId, UUID assessmentId, String targetValue) {
        UUID pid = UUID.fromString(projectId);
        String domain = extractDomain(targetValue);
        List<String> warnings = new ArrayList<>();
        List<String> sources = new ArrayList<>();

        // 1. DNS records
        Map<String, List<String>> dns = new LinkedHashMap<>();
        for (String type : List.of("A", "AAAA", "MX", "TXT", "NS", "CNAME")) {
            dns.put(type, dnsLookup.lookup(domain, type));
        }
        sources.add("DNS lookup (A, AAAA, MX, TXT, NS, CNAME)");
        Map<String, Object> dnsMeta = new LinkedHashMap<>();
        dnsMeta.put("dns", dns);
        UUID domainAsset = assetRepository.upsertAsset(pid, "DOMAIN", domain, "osint", dnsMeta);
        for (String ip : dns.get("A")) {
            UUID ipAsset = assetRepository.upsertAsset(pid, "IP", ip, "osint", Map.of("record", "A"));
            assetRepository.addRelation(pid, domainAsset, ipAsset, "resolves_to", "dns");
        }
        for (String ip : dns.get("AAAA")) {
            UUID ipAsset = assetRepository.upsertAsset(pid, "IP", ip, "osint", Map.of("record", "AAAA"));
            assetRepository.addRelation(pid, domainAsset, ipAsset, "resolves_to", "dns");
        }
        for (String ns : dns.get("NS")) {
            UUID nsAsset = assetRepository.upsertAsset(pid, "DOMAIN", normalizeName(ns), "osint",
                    Map.of("role", "nameserver"));
            assetRepository.addRelation(pid, domainAsset, nsAsset, "uses_nameserver", "dns");
        }
        for (String mx : dns.get("MX")) {
            UUID mxAsset = assetRepository.upsertAsset(pid, "DOMAIN", normalizeName(mx), "osint",
                    Map.of("role", "mail_exchange"));
            assetRepository.addRelation(pid, domainAsset, mxAsset, "uses_mail_server", "dns");
        }
        for (String cname : dns.get("CNAME")) {
            UUID cnameAsset = assetRepository.upsertAsset(pid, "DOMAIN", normalizeName(cname), "osint",
                    Map.of("role", "cname_target"));
            assetRepository.addRelation(pid, domainAsset, cnameAsset, "alias_of", "dns");
        }

        // 2. Certificate transparency via crt.sh
        Set<String> subdomains = new LinkedHashSet<>();
        String ctUrl = "https://crt.sh/?q=%25." + URLEncoder.encode(domain, StandardCharsets.UTF_8) + "&output=json";
        sources.add(ctUrl);
        try {
            HttpResult ct = http.get(ctUrl, Map.of("Accept", "application/json"));
            if (ct.status() == 200 && ct.body() != null && ct.body().startsWith("[")) {
                JsonNode entries = Json.mapper().readTree(ct.body());
                for (JsonNode entry : entries) {
                    for (String raw : entry.path("name_value").asText("").split("\\R")) {
                        String name = raw.trim().toLowerCase(Locale.ROOT);
                        if (name.startsWith("*.")) {
                            name = name.substring(2);
                        }
                        if ((name.equals(domain) || name.endsWith("." + domain))
                                && SUBDOMAIN.matcher(name).matches() && subdomains.size() < MAX_SUBDOMAINS) {
                            subdomains.add(name);
                        }
                    }
                }
            } else {
                warnings.add("Certificate transparency lookup returned HTTP " + ct.status());
            }
        } catch (Exception e) {
            warnings.add("Certificate transparency lookup failed: " + e.getMessage());
        }
        for (String sub : subdomains) {
            if (sub.equals(domain)) {
                continue;
            }
            UUID subAsset = assetRepository.upsertAsset(pid, "SUBDOMAIN", sub, "certificate_transparency",
                    Map.of("sourceUrl", ctUrl));
            assetRepository.addRelation(pid, subAsset, domainAsset, "subdomain_of", "certificate_transparency");
        }

        // 3. Technology fingerprinting from public page headers and HTML
        List<String> technologies = new ArrayList<>();
        String pageUrl = null;
        try {
            HttpResult page;
            String url = "https://" + domain + "/";
            try {
                page = http.get(url, Map.of());
            } catch (Exception httpsFailure) {
                url = "http://" + domain + "/";
                page = http.get(url, Map.of());
            }
            pageUrl = url;
            sources.add(pageUrl);
            Map<String, String> hints = new LinkedHashMap<>();
            addHint(technologies, hints, "Server", page.header("Server"));
            addHint(technologies, hints, "X-Powered-By", page.header("X-Powered-By"));
            addHint(technologies, hints, "X-Generator", page.header("X-Generator"));
            String body = page.body() == null ? "" : page.body();
            Matcher gen = META_GENERATOR.matcher(body);
            if (gen.find()) {
                addHint(technologies, hints, "Meta generator", gen.group(1));
            }
            for (String cookie : page.headerValues("Set-Cookie")) {
                String lower = cookie.toLowerCase(Locale.ROOT);
                if (lower.startsWith("jsessionid")) {
                    addHint(technologies, hints, "Cookie", "Java (JSESSIONID)");
                } else if (lower.startsWith("phpsessid")) {
                    addHint(technologies, hints, "Cookie", "PHP (PHPSESSID)");
                } else if (lower.startsWith("asp.net_sessionid")) {
                    addHint(technologies, hints, "Cookie", "ASP.NET");
                } else if (lower.startsWith("csrftoken")) {
                    addHint(technologies, hints, "Cookie", "Django");
                }
            }
            Matcher scripts = SCRIPT_SRC.matcher(body);
            int scanned = 0;
            while (scripts.find() && scanned < 200) {
                scanned++;
                String src = scripts.group(1).toLowerCase(Locale.ROOT);
                if (src.contains("jquery")) {
                    addHint(technologies, hints, "Script", "jQuery");
                } else if (src.contains("react")) {
                    addHint(technologies, hints, "Script", "React");
                } else if (src.contains("angular")) {
                    addHint(technologies, hints, "Script", "Angular");
                } else if (src.contains("bootstrap")) {
                    addHint(technologies, hints, "Script", "Bootstrap");
                } else if (src.contains("wp-content")) {
                    addHint(technologies, hints, "Script", "WordPress");
                }
            }
            for (Map.Entry<String, String> e : hints.entrySet()) {
                UUID techAsset = assetRepository.upsertAsset(pid, "TECHNOLOGY", e.getValue(), "fingerprint",
                        Map.of("hint", e.getKey()));
                assetRepository.addRelation(pid, domainAsset, techAsset, "uses_technology", "fingerprint");
            }
        } catch (Exception e) {
            warnings.add("Technology fingerprint failed: " + e.getMessage());
        }

        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("domain", domain);
        summary.put("assessmentId", assessmentId);
        summary.put("dns", dns);
        summary.put("subdomainsFound", subdomains.size());
        summary.put("technologies", technologies);
        summary.put("pageUrl", pageUrl);
        summary.put("sources", sources);
        summary.put("warnings", warnings);
        summary.put("scope", "passive public sources only");
        return summary;
    }

    private static void addHint(List<String> technologies, Map<String, String> hints, String source, String value) {
        if (value == null || value.isBlank()) {
            return;
        }
        String cleaned = value.trim();
        if (cleaned.length() > 120) {
            cleaned = cleaned.substring(0, 120);
        }
        if (!hints.containsKey(cleaned)) {
            hints.put(cleaned, source);
            technologies.add(cleaned);
        }
    }

    static String extractDomain(String targetValue) {
        String value = targetValue.trim();
        if (value.startsWith("http://") || value.startsWith("https://")) {
            try {
                String host = URI.create(value).getHost();
                if (host != null) {
                    return host.toLowerCase(Locale.ROOT);
                }
            } catch (Exception ignored) {
                // fall through
            }
        }
        return normalizeName(value);
    }

    private static String normalizeName(String value) {
        String v = value.trim().toLowerCase(Locale.ROOT);
        while (v.endsWith(".")) {
            v = v.substring(0, v.length() - 1);
        }
        return v;
    }
}
