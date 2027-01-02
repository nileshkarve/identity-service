package com.savannah.identity.bdd.support;

import lombok.RequiredArgsConstructor;
import org.springframework.core.env.Environment;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.test.web.servlet.client.EntityExchangeResult;
import org.springframework.test.web.servlet.client.RestTestClient;
import tools.jackson.databind.ObjectMapper;
import java.net.URI;
import java.util.Map;
import java.util.stream.Collectors;

@Component
@RequiredArgsConstructor
public class RestClientHelper {
    private final RestTestClient client;
    private final ScenarioContext context;
    private final ObjectMapper mapper;
    private final Environment environment;

    public EntityExchangeResult<String> get(String path) { return capture(client.get().uri(path).exchange().returnResult(String.class)); }

    public EntityExchangeResult<String> postJson(String path, Object body) {
        return capture(client.post().uri(path).contentType(MediaType.APPLICATION_JSON)
                .body(body).exchange().returnResult(String.class));
    }

    public EntityExchangeResult<String> patchJson(String path, Object body) {
        return capture(client.patch().uri(path).contentType(MediaType.APPLICATION_JSON)
                .body(body).exchange().returnResult(String.class));
    }

    public EntityExchangeResult<String> putJson(String path, Object body) {
        return capture(client.put().uri(path).contentType(MediaType.APPLICATION_JSON)
                .body(body).exchange().returnResult(String.class));
    }

    public EntityExchangeResult<String> delete(String path) {
        return capture(client.delete().uri(path).exchange().returnResult(String.class));
    }

    private EntityExchangeResult<String> capture(EntityExchangeResult<String> result) {
        context.setLastResponse(result);
        return result;
    }

    @SuppressWarnings("unchecked")
    public Map<String, Object> readJsonMap(String body) {
        return mapper.readValue(body, Map.class);
    }

    public String extractCookiePair(EntityExchangeResult<?> result, String prefix) {
        return result.getResponseHeaders().getOrEmpty("Set-Cookie").stream()
                .map(value -> value.split(";", 2)[0]).filter(value -> value.startsWith(prefix)).findFirst().orElse(null);
    }

    public String extractAllCookiePairs(EntityExchangeResult<?> result) {
        return result.getResponseHeaders().getOrEmpty("Set-Cookie").stream()
                .map(value -> value.split(";", 2)[0]).collect(Collectors.joining("; "));
    }

    public URI buildServerUri(String path) {
        String port = environment.getRequiredProperty("local.server.port");
        String contextPath = environment.getProperty("server.servlet.context-path", "");
        return URI.create("https://localhost:" + port + contextPath + path);
    }
}
