package com.savannah.identity.bdd;

import com.savannah.identity.security.ApplicationContextCookie;
import com.savannah.identity.util.CryptoUtils;
import java.util.Base64;
import java.util.Map;
import java.util.UUID;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.client.RestTestClient;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.web.util.UriComponentsBuilder;

final class BrowserRequests {
    private static final String CONSOLE = "IDENTITY_CONSOLE";
    private static final String CALLBACK = "https://localhost:3000/oauth/callback";

    private BrowserRequests() { }

    static void csrf(RestTestClient client, HttpHeaders headers) {
        var response = client.get().uri("/api/v1/csrf").exchange().expectStatus().isOk().returnResult(String.class);
        String pair = response.getResponseHeaders().getOrEmpty(HttpHeaders.SET_COOKIE).stream()
                .filter(cookie -> cookie.startsWith("XSRF-TOKEN=")).findFirst().orElseThrow().split(";", 2)[0];
        String existing = headers.getFirst(HttpHeaders.COOKIE);
        headers.set(HttpHeaders.COOKIE, existing == null ? pair : existing + "; " + pair);
        headers.set("X-XSRF-TOKEN", pair.substring(pair.indexOf('=') + 1));
    }

    static void console(RestTestClient client, HttpHeaders headers, String email, String password) {
        var login = client.post().uri("/api/v1/authentication-sessions").headers(h -> csrf(client, h))
                .contentType(MediaType.APPLICATION_JSON)
                .body(Map.of("email", email, "applicationCode", CONSOLE, "password", password))
                .exchange().returnResult(String.class);
        if (login.getStatus().value() == 401) return;
        org.assertj.core.api.Assertions.assertThat(login.getStatus().value()).isEqualTo(200);
        String cookie = login.getResponseHeaders().getOrEmpty(HttpHeaders.SET_COOKIE).stream()
                .filter(value -> value.startsWith(ApplicationContextCookie.name(CONSOLE) + "="))
                .findFirst().orElseThrow().split(";", 2)[0];
        String verifier = UUID.randomUUID().toString() + UUID.randomUUID();
        headers.setBearerAuth(exchange(client, authorize(client, cookie, verifier), verifier));
    }

    private static String authorize(RestTestClient client, String cookie, String verifier) {
        String challenge = Base64.getUrlEncoder().withoutPadding().encodeToString(CryptoUtils.sha256(verifier));
        var result = client.get().uri(builder -> builder.path("/oauth2/authorize")
                .queryParam("client_id", "identity-console").queryParam("response_type", "code")
                .queryParam("redirect_uri", CALLBACK).queryParam("scope", "openid profile email identity:console")
                .queryParam("code_challenge_method", "S256").queryParam("code_challenge", challenge)
                .queryParam("state", UUID.randomUUID().toString()).build())
                .header(HttpHeaders.COOKIE, cookie).exchange().expectStatus().is3xxRedirection().returnResult(String.class);
        var location = result.getResponseHeaders().getLocation();
        return UriComponentsBuilder.fromUri(java.util.Objects.requireNonNull(location)).build().getQueryParams().getFirst("code");
    }

    private static String exchange(RestTestClient client, String code, String verifier) {
        var form = new LinkedMultiValueMap<String, String>();
        form.add("grant_type", "authorization_code");
        form.add("client_id", "identity-console");
        form.add("code", code);
        form.add("redirect_uri", CALLBACK);
        form.add("code_verifier", verifier);
        return client.post().uri("/oauth2/token").contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .body(form).exchange().expectStatus().isOk().returnResult(Map.class).getResponseBody().get("access_token").toString();
    }
}
