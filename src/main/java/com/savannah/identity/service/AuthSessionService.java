package com.savannah.identity.service;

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
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AuthSessionService {
    private final ApplicationPasswordService passwords;
    private final ApplicationAccountRepository accounts;
    private final ApplicationAccountAuthMethodRepository methods;
    private final ApplicationAuthenticationSessionRepository sessions;
    private final Clock clock;
    private final byte[] hmacKey;
    private final Duration ttl;
    private final SecureRandom random = new SecureRandom();

    public AuthSessionService(ApplicationPasswordService passwords,
            ApplicationAccountRepository accounts, ApplicationAccountAuthMethodRepository methods,
            ApplicationAuthenticationSessionRepository sessions, Clock clock,
            @Value("${identity.app-session.hmac-key}") String configuredKey,
            @Value("${identity.app-session.ttl:PT8H}") Duration ttl) {
        this.passwords = passwords;
        this.accounts = accounts;
        this.methods = methods;
        this.sessions = sessions;
        this.clock = clock;
        try { this.hmacKey = Base64.getDecoder().decode(configuredKey);
        }
        catch (RuntimeException ex) { throw new IllegalStateException("IDENTITY_APP_SESSION_HMAC_KEY must be base64 encoded", ex);
        }
        if (this.hmacKey.length < 32) throw new IllegalStateException("IDENTITY_APP_SESSION_HMAC_KEY must contain at least 32 bytes");
        this.ttl = ttl;
    }

    /**
     * Authenticates an application password and issues an opaque app-scoped session reference.
     * Bad-credential exceptions do not roll back the failed-attempt state recorded by the
     * password service.
     *
     * @param email global identity email
     * @param appCode application that owns the requested account
     * @param password plaintext password presented by the user
     * @param sourceIp remote address supplied by the HTTP request
     * @return the one-time raw reference and its expiration for the HttpOnly cookie response
     * @throws BadCredentialsException when the account cannot authenticate
     */
    @Transactional(noRollbackFor = BadCredentialsException.class)
    public IssuedSession authenticate(String email, String appCode, String password, String sourceIp) {
        ApplicationAccount account = passwords.authenticate(email, appCode, password, sourceIp);
        ApplicationAccountAuthMethod method = methods.findByApplicationAccountIdAndMethodType(account.getId(), com.savannah.identity.IdentityConstants.PASSWORD)
                .filter(value -> value.getStatus() == EntityStatus.ACTIVE)
                .orElseThrow(() -> new BadCredentialsException("Password authentication is unavailable"));
        return issue(account.getId(), account.getApplicationId(), method.getMethodType());
    }

    /**
     * Issues a session after verifying an active application-scoped Google OIDC method.
     *
     * @param accountId application account authenticated by the federated callback
     * @param appId application that must own the account
     * @return the one-time raw reference and its expiration
     * @throws BadCredentialsException if the account or Google method is inactive or mismatched
     */
    @Transactional
    public IssuedSession federated(UUID accountId, UUID appId) {
        ApplicationAccount account=accounts.findById(accountId).filter(a->a.getApplicationId().equals(appId))
                .filter(a->a.getStatus()==ApplicationAccountStatus.ACTIVE).orElseThrow(()->new BadCredentialsException("Application account is unavailable"));
        ApplicationAccountAuthMethod method=methods.findByApplicationAccountIdAndMethodType(accountId,com.savannah.identity.IdentityConstants.GOOGLE_OIDC)
                .filter(m->m.getStatus()==EntityStatus.ACTIVE).orElseThrow(()->new BadCredentialsException("Federated authentication is unavailable"));
        return issue(accountId, appId, method.getMethodType());
    }

    /**
     * Resolves an active opaque reference within one application and refreshes its use time.
     *
     * @param reference raw reference from the matching application cookie
     * @param appId application that is requesting the context
     * @return the active session, or {@code null} for missing, invalid, expired, or revoked references
     */
    @Transactional
    public ApplicationAuthenticationSession resolve(String reference, UUID appId) {
        if (reference == null || reference.isBlank()) return null;
        Instant now = Instant.now(clock);
        ApplicationAuthenticationSession session = sessions.findActiveContext(digest(reference), appId, now).orElse(null);
        if (session == null) return null;
        session.touch(now);
        return session;
    }

    /**
     * Revokes an active application-scoped session reference.
     *
     * @param reference raw reference from the matching application cookie
     * @param appId application that owns the reference
     * @return {@code true} when a live session was revoked
     */
    @Transactional
    public boolean revoke(String reference, UUID appId) {
        ApplicationAuthenticationSession session = resolve(reference, appId);
        if (session == null) return false;
        session.revoke(Instant.now(clock));
        return true;
    }

    private byte[] digest(String reference) {
        try {
            Mac mac = Mac.getInstance(com.savannah.identity.IdentityConstants.HMAC_SHA_256);
            mac.init(new SecretKeySpec(hmacKey, com.savannah.identity.IdentityConstants.HMAC_SHA_256));
            return mac.doFinal(reference.getBytes(StandardCharsets.US_ASCII));
        } catch (Exception ex) { throw new IllegalStateException("Unable to hash application context reference", ex);
        }
    }
    private IssuedSession issue(UUID accountId, UUID appId, String method) {
        byte[] value=new byte[32];
        random.nextBytes(value);
        String reference=Base64.getUrlEncoder().withoutPadding().encodeToString(value);
        ApplicationAuthenticationSession session=new ApplicationAuthenticationSession(accountId,appId,digest(reference),method,Instant.now(clock).plus(ttl));
        sessions.save(session);
        return new IssuedSession(reference,session.getExpiresAt());
    }
    public record IssuedSession(String reference, Instant expiresAt) { }
}
