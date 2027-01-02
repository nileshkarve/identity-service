package com.savannah.identity.service;
import com.savannah.identity.entity.ApplicationAuthenticationSession;
import java.time.Instant;
import java.util.UUID;

public interface AuthSessionService {
    void revokeByApplicationCode(String reference, String applicationCode);
    public IssuedSession authenticate(String email, String appCode, String password, String sourceIp);
    public IssuedSession federated(UUID accountId, UUID appId);
    public ApplicationAuthenticationSession resolve(String reference, UUID appId);
    public boolean revoke(String reference, UUID appId);
    public record IssuedSession(String reference, Instant expiresAt) { }
}
