package com.sentinelforge.common.http;

import com.sentinelforge.common.error.ApiException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;

/**
 * Outbound HTTP client with fixed limits.
 * No redirects, bounded timeout, bounded response size.
 * Callers must enforce scope before calling this class for target requests.
 */
@Component
public class OutboundHttpClient {

    public static final String USER_AGENT = "SentinelForge-Security-Scanner/0.1 (authorized-testing)";
    private static final int MAX_BODY_BYTES = 512 * 1024;

    private final HttpClient client = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5))
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();

    public HttpResult get(String url, Map<String, String> headers) {
        return request("GET", url, headers, null);
    }

    public HttpResult postJson(String url, String json, Map<String, String> headers) {
        var all = new java.util.LinkedHashMap<String, String>(headers);
        all.put("Content-Type", "application/json");
        return request("POST", url, all, json);
    }

    public HttpResult request(String method, String url, Map<String, String> headers, String body) {
        try {
            HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(url))
                    .timeout(Duration.ofSeconds(10))
                    .header("User-Agent", USER_AGENT)
                    .header("Accept", "*/*");
            if (headers != null) {
                headers.forEach(builder::header);
            }
            HttpRequest.BodyPublisher publisher = body == null
                    ? HttpRequest.BodyPublishers.noBody()
                    : HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8);
            builder.method(method, publisher);
            HttpResponse<InputStream> response =
                    client.send(builder.build(), HttpResponse.BodyHandlers.ofInputStream());
            String text;
            try (InputStream in = response.body()) {
                byte[] bytes = in.readNBytes(MAX_BODY_BYTES);
                text = new String(bytes, StandardCharsets.UTF_8);
            }
            return new HttpResult(response.statusCode(), response.headers().map(), text);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new ApiException(HttpStatus.BAD_GATEWAY, "HTTP request was interrupted");
        } catch (Exception e) {
            throw new ApiException(HttpStatus.BAD_GATEWAY, "HTTP request failed: " + e.getClass().getSimpleName());
        }
    }
}
