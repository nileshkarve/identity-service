package com.savannah.identity.service;
import com.savannah.identity.entity.ApplicationAccount;
import java.time.Instant;
import java.util.List;

public interface GoogleOidcRegistrationService {
    public void validateClaims(String issuer, String subject, List<String> audiences, Object emailVerified, Instant expiresAt, String expectedAudience, Instant now);
    public ApplicationAccount register(String clientId, String issuer, String subject, String email, String displayName, boolean emailVerified);
    public ApplicationAccount register(String applicationCode, String clientId, String issuer, String subject, String email, String displayName, boolean emailVerified);
}
