package com.savannah.identity.security;

import java.util.UUID;
import tools.jackson.databind.json.JsonMapper;

public record ApplicationGrantContext(UUID accountId, UUID applicationId, String method, UUID sessionId) {
    private static final JsonMapper JSON = JsonMapper.builder().build();

    public ApplicationGrantContext {
        if (accountId == null || applicationId == null || sessionId == null || method == null || method.isBlank()) {
            throw new IllegalArgumentException("Missing authorization context");
        }
    }

    public String encode() {
        return JSON.writeValueAsString(this);
    }

    public static ApplicationGrantContext decode(String details) {
        return JSON.readValue(details, ApplicationGrantContext.class);
    }
}
