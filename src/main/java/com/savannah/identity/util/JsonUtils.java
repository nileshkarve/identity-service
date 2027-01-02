package com.savannah.identity.util;

import tools.jackson.core.JacksonException;
import tools.jackson.databind.json.JsonMapper;

public final class JsonUtils {
    private static final JsonMapper MAPPER = JsonMapper.builder().build();
    private JsonUtils() { }
    public static String registrationResponse(Object value) {
        try { return MAPPER.writeValueAsString(value); }
        catch (JacksonException ex) { throw new IllegalStateException("Registration response could not be serialized", ex); }
    }
}
