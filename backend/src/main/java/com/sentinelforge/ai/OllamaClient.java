package com.sentinelforge.ai;

import com.sentinelforge.common.json.Json;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Minimal client for a locally hosted Ollama server. Used only when AI is enabled.
 */
@Component
public class OllamaClient {

    private static final Logger log = LoggerFactory.getLogger(OllamaClient.class);

    private final boolean enabled;
    private final String baseUrl;
    private final String model;
    private final HttpClient client = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(3))
            .build();

    public OllamaClient(
            @Value("${sentinelforge.ai.enabled:false}") boolean enabled,
            @Value("${sentinelforge.ai.ollama-url:http://127.0.0.1:11434}") String baseUrl,
            @Value("${sentinelforge.ai.model:llama3.2:1b}") String model) {
        this.enabled = enabled;
        this.baseUrl = baseUrl;
        this.model = model;
    }

    public boolean enabled() {
        return enabled;
    }

    public String model() {
        return model;
    }

    /**
     * Sends a chat request. Returns empty when AI is disabled or Ollama is unreachable.
     */
    public Optional<String> chat(String systemPrompt, String userPrompt) {
        if (!enabled) {
            return Optional.empty();
        }
        try {
            String body = Json.write(Map.of(
                    "model", model,
                    "stream", false,
                    "messages", List.of(
                            Map.of("role", "system", "content", systemPrompt),
                            Map.of("role", "user", "content", userPrompt))));
            HttpRequest request = HttpRequest.newBuilder(URI.create(baseUrl + "/api/chat"))
                    .timeout(Duration.ofSeconds(90))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(body))
                    .build();
            HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() != 200) {
                log.warn("Ollama returned HTTP {}", response.statusCode());
                return Optional.empty();
            }
            Map<?, ?> parsed = Json.read(response.body(), Map.class);
            Object message = parsed.get("message");
            if (message instanceof Map<?, ?> m && m.get("content") instanceof String content
                    && !content.isBlank()) {
                return Optional.of(content.trim());
            }
            return Optional.empty();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return Optional.empty();
        } catch (Exception e) {
            log.warn("Ollama request failed: {}", e.getMessage());
            return Optional.empty();
        }
    }
}
