package com.savannah.identity.bdd.support;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Map;
import java.util.stream.Collectors;

public final class BddTestUtils {
    private BddTestUtils() {}

    public static String readClasspathResource(String path) {
        try (var input = BddTestUtils.class.getClassLoader().getResourceAsStream(path)) {
            if (input == null) throw new IllegalStateException("Missing BDD resource: " + path);
            return new String(input.readAllBytes(), StandardCharsets.UTF_8);
        } catch (java.io.IOException failure) {
            throw new IllegalStateException("Cannot read BDD resource: " + path, failure);
        }
    }

    public static Map<String, String> parseQueryParams(URI uri) {
        if (uri.getRawQuery() == null) return Map.of();
        return Arrays.stream(uri.getRawQuery().split("&")).map(part -> part.split("=", 2))
                .collect(Collectors.toMap(part -> URLDecoder.decode(part[0], StandardCharsets.UTF_8),
                        part -> part.length == 2 ? URLDecoder.decode(part[1], StandardCharsets.UTF_8) : "",
                        (first, second) -> second));
    }

    public static String queryParam(URI uri, String name) { return parseQueryParams(uri).get(name); }

    public static String extractLinkToken(String body, String parameterName) {
        var matcher = java.util.regex.Pattern.compile("[?&]" + java.util.regex.Pattern.quote(parameterName) + "=([^\\s&]+)").matcher(body);
        if (!matcher.find()) throw new IllegalStateException("BDD link token missing");
        return URLDecoder.decode(matcher.group(1), StandardCharsets.UTF_8);
    }

    public static String appUrl(String code, String path) {
        return "https://" + code.toLowerCase(java.util.Locale.ROOT).replace('_', '-') + ".savannah.test/" + path;
    }
}
