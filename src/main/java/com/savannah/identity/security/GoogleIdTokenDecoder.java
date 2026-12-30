package com.savannah.identity.security;
import com.savannah.identity.config.IdentityProperties;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.stereotype.Component;

@Component
public class GoogleIdTokenDecoder {
    private final JwtDecoder decoder;
    private final String clientId;

    public GoogleIdTokenDecoder(
            @Value("${spring.security.oauth2.client.provider.google.jwk-set-uri:https://www.googleapis.com/oauth2/v3/certs}") String jwkSetUri,
            IdentityProperties properties,
            @Value("${spring.security.oauth2.client.registration.google.client-id:}") String clientId) {
        this.clientId = clientId;
        NimbusJwtDecoder jwtDecoder = NimbusJwtDecoder.withJwkSetUri(jwkSetUri).build();
        OAuth2TokenValidator<Jwt> issuerAndTime = JwtValidators.createDefaultWithIssuer(properties.oidc().google().expectedIssuer());
        jwtDecoder.setJwtValidator(token -> {
            OAuth2TokenValidatorResult basic = issuerAndTime.validate(token);
            if (basic.hasErrors()) return basic;
            if (clientId.isBlank() || !token.getAudience().contains(clientId)) {
                return OAuth2TokenValidatorResult.failure(new OAuth2Error("invalid_token", "Unexpected audience", null));
            }
            return OAuth2TokenValidatorResult.success();
        });
        this.decoder = jwtDecoder;
    }

    public Jwt decode(String token) { return decoder.decode(token);
    }
    public String clientId() { return clientId;
    }
}
