package com.sentinelforge.ml;

import com.sentinelforge.common.error.ApiException;
import com.sentinelforge.common.json.Json;
import java.time.Duration;
import java.util.Map;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

/**
 * HTTP client for the Python ML service (FastAPI).
 */
@Component
public class MlClient {

    private final RestClient client;

    public MlClient(@Value("${sentinelforge.ml.base-url:http://127.0.0.1:8001}") String baseUrl) {
        SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
        factory.setConnectTimeout(Duration.ofSeconds(3));
        factory.setReadTimeout(Duration.ofSeconds(15));
        this.client = RestClient.builder().baseUrl(baseUrl).requestFactory(factory).build();
    }

    @SuppressWarnings("unchecked")
    public Map<String, Object> triage(Map<String, Object> finding) {
        return post("/predict/triage", finding);
    }

    @SuppressWarnings("unchecked")
    public Map<String, Object> similar(Map<String, Object> request) {
        return post("/predict/similar", request);
    }

    public Map<String, Object> modelInfo() {
        try {
            return client.get().uri("/models/current").retrieve().body(Map.class);
        } catch (RestClientException e) {
            throw ApiException.serviceUnavailable("ML service is not reachable");
        }
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> post(String path, Map<String, Object> body) {
        try {
            String response = client.post().uri(path)
                    .header("Content-Type", "application/json")
                    .body(Json.write(body))
                    .retrieve()
                    .body(String.class);
            return Json.read(response, Map.class);
        } catch (RestClientException e) {
            throw ApiException.serviceUnavailable(
                    "ML service request failed. Check that the ML service is running at " + path);
        }
    }
}
