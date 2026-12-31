package com.savannah.identity.security;

import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.jwk.source.JWKSourceBuilder;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jose.util.Resource;
import com.nimbusds.jose.util.ResourceRetriever;
import com.savannah.identity.config.IdentityProperties;
import lombok.extern.slf4j.Slf4j;
import org.jspecify.annotations.NonNull;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

import java.io.IOException;
import java.net.MalformedURLException;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.URL;
import java.net.http.HttpClient;
import java.time.Duration;

@Slf4j
@Component
public class GoogleIdTokenDecoder {
    private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(2);
    private static final Duration READ_TIMEOUT = Duration.ofSeconds(3);
    private final JwtDecoder decoder;
    private final String clientId;


    public GoogleIdTokenDecoder(
            @Value("${spring.security.oauth2.client.provider.google.jwk-set-uri:https://www.googleapis.com/oauth2/v3/certs}") String jwkSetUri,
            IdentityProperties properties,
            @Value("${spring.security.oauth2.client.registration.google.client-id:}") String clientId) {
        this.clientId = clientId;
        String issuer = properties.oidc().google().expectedIssuer();
        log.info("Initializing Google token decoder (issuer={}, jwkSetUri={})", issuer, jwkSetUri);

        RestClient restClient = RestClient.builder()
                .requestFactory(requestFactory())
                .build();

        NimbusJwtDecoder jwtDecoder = NimbusJwtDecoder
                .withJwkSource(createJwkSource(jwkSetUri, restClient))
                .build();
        jwtDecoder.setJwtValidator(validator(issuer, clientId));
        this.decoder = jwtDecoder;
    }

    private static JWKSource<SecurityContext> createJwkSource(String jwkSetUri, RestClient restClient) {
        URL jwkSetUrl = createjwkSetUrl(jwkSetUri);
        ResourceRetriever resourceRetriever = url -> {
            try {
                ResponseEntity<String> response = restClient.get()
                        .uri(url.toURI())
                        .accept(MediaType.APPLICATION_JSON, MediaType.parseMediaType("application/jwk-set+json"))
                        .retrieve()
                        .toEntity(String.class);

                return extractJwkSetResource(url, response);
            } catch (RestClientException | URISyntaxException ex) {
                throw new IOException("Failed to retrieve JWK Set from " + url, ex);
            }
        };

        return JWKSourceBuilder.create(jwkSetUrl, resourceRetriever)
                .build();
    }

    private static @NonNull Resource extractJwkSetResource(URL url, ResponseEntity<String> response) throws IOException {
        String body = response.getBody();
        if (body == null) {
            throw new IOException("Empty JWK Set response from " + url);
        }
        MediaType contentType = response.getHeaders().getContentType();
        return new Resource(
                body,
                contentType != null ? contentType.toString() : MediaType.APPLICATION_JSON_VALUE
        );
    }

    private static @NonNull URL createjwkSetUrl(String jwkSetUri) {
        URL jwkSetUrl;
        try {
            jwkSetUrl = URI.create(jwkSetUri).toURL();
        } catch (MalformedURLException | IllegalArgumentException ex) {
            throw new IllegalArgumentException("Invalid JWK Set URI: " + jwkSetUri, ex);
        }
        return jwkSetUrl;
    }

    private JdkClientHttpRequestFactory requestFactory() {
        HttpClient client = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1)
                .connectTimeout(CONNECT_TIMEOUT).build();
        JdkClientHttpRequestFactory factory = new JdkClientHttpRequestFactory(client);
        factory.setReadTimeout(READ_TIMEOUT);
        return factory;
    }

    private OAuth2TokenValidator<Jwt> validator(String issuer, String audience) {
        var basic = JwtValidators.createDefaultWithIssuer(issuer);
        return token -> {
            var result = basic.validate(token);
            if (result.hasErrors()) return result;
            if (audience.isBlank() || !token.getAudience().contains(audience))
                return OAuth2TokenValidatorResult.failure(new OAuth2Error("invalid_token", "Unexpected audience", null));
            return OAuth2TokenValidatorResult.success();
        };
    }

    public Jwt decode(String token) {
        log.info("Decoding Google ID token");
        Jwt result = decoder.decode(token);
        log.debug("Google ID token decoded");
        return result;
    }

    public String clientId() { return clientId; }
}
