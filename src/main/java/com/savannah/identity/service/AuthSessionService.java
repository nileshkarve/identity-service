package com.savannah.identity.service;
import com.savannah.identity.util.CryptoUtils;
import com.savannah.identity.constant.IdentityConstants;
import com.savannah.identity.entity.ApplicationAccount;
import com.savannah.identity.entity.ApplicationAccountAuthMethod;
import com.savannah.identity.entity.ApplicationAccountStatus;
import com.savannah.identity.entity.ApplicationAuthenticationSession;
import com.savannah.identity.entity.EntityStatus;
import com.savannah.identity.repository.ApplicationAccountAuthMethodRepository;
import com.savannah.identity.repository.ApplicationAccountRepository;
import com.savannah.identity.repository.ApplicationAuthenticationSessionRepository;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

public interface AuthSessionService {
    void revokeByApplicationCode(String reference, String applicationCode);
    public IssuedSession authenticate(String email, String appCode, String password, String sourceIp);
    public IssuedSession federated(UUID accountId, UUID appId);
    public ApplicationAuthenticationSession resolve(String reference, UUID appId);
    public boolean revoke(String reference, UUID appId);
    public record IssuedSession(String reference, Instant expiresAt) { }
}
