package com.savannah.identity.service;

import java.time.Instant;
import java.util.List;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.stereotype.Component;

/** Validates security-critical claims after Spring Security has verified the ID-token signature. */
@Component
public class GoogleOidcClaimsValidator {
    public void validate(String issuer, String subject, List<String> audiences, Object emailVerified,
            Instant expiresAt, String expectedIssuer, String expectedAudience, Instant now) {
        if (issuer == null || !issuer.equals(expectedIssuer) || subject == null || subject.isBlank()
                || audiences == null || !audiences.contains(expectedAudience)
                || !Boolean.TRUE.equals(emailVerified) || expiresAt == null || !expiresAt.isAfter(now)) {
            throw invalidToken();
        }
    }

    public void validateNonceAndState(String expectedNonce, String actualNonce,
            String expectedState, String actualState) {
        if (expectedNonce == null || actualNonce == null || !expectedNonce.equals(actualNonce)
                || expectedState == null || actualState == null || !expectedState.equals(actualState)) {
            throw invalidToken();
        }
    }

    private static OAuth2AuthenticationException invalidToken() {
        return new OAuth2AuthenticationException(new OAuth2Error("invalid_token"));
    }
}
