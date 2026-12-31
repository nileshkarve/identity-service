package com.savannah.identity.security;

import com.savannah.identity.config.IdentityProperties;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestTemplate;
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
        NimbusJwtDecoder jwtDecoder = NimbusJwtDecoder.withJwkSetUri(jwkSetUri)
                .restOperations(new RestTemplate(requestFactory())).build();
        jwtDecoder.setJwtValidator(validator(issuer, clientId));
        this.decoder = jwtDecoder;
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
