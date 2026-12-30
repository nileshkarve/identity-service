package com.savannah.identity.service.impl;
import com.savannah.identity.config.IdentityProperties;
import com.savannah.identity.service.*;
import com.savannah.identity.util.CryptoUtils;
import com.savannah.identity.constant.IdentityConstants;

import com.savannah.identity.entity.ApplicationAccount;
import com.savannah.identity.entity.ApplicationAccountAuthMethod;
import com.savannah.identity.entity.ApplicationAccountStatus;
import com.savannah.identity.entity.ApplicationAuthenticationSession;
import com.savannah.identity.entity.EntityStatus;
import com.savannah.identity.repository.ApplicationAccountAuthMethodRepository;
import com.savannah.identity.repository.ApplicationRepository;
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

@Service
public class AuthSessionServiceImpl implements AuthSessionService {
    private final AccountAccessService access;
    private final ApplicationPasswordService passwords;
    private final ApplicationAuthenticationSessionRepository sessions;
    private final Clock clock;
    private final byte[] hmacKey;
    private final Duration ttl;
    private final SecureRandom random = new SecureRandom();

    public AuthSessionServiceImpl(ApplicationPasswordService passwords, ApplicationAuthenticationSessionRepository sessions, Clock clock, IdentityProperties properties, AccountAccessService access) {
        this.access = access;
        this.passwords = passwords;
        this.sessions = sessions;
        this.clock = clock;
        this.hmacKey = CryptoUtils.decodeBase64Key(properties.appSession().hmacKey(),
                IdentityConstants.MIN_HMAC_KEY_BYTES, "IDENTITY_APP_SESSION_HMAC_KEY");
        this.ttl = properties.appSession().ttl();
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
        ApplicationAccountAuthMethod method = access.authMethods().findByApplicationAccountIdAndMethodType(account.getId(), IdentityConstants.PASSWORD)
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
        ApplicationAccount account=access.accounts().findById(accountId).filter(a->a.getApplicationId().equals(appId))
                .filter(a->a.getStatus()==ApplicationAccountStatus.ACTIVE).orElseThrow(()->new BadCredentialsException("Application account is unavailable"));
        ApplicationAccountAuthMethod method=access.authMethods().findByApplicationAccountIdAndMethodType(accountId,IdentityConstants.GOOGLE_OIDC)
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
    @Transactional
    public void revokeByApplicationCode(String reference, String applicationCode) {
        if (reference == null) return;
        access.findApplicationByCode(applicationCode).ifPresent(app -> revoke(reference, app.getId()));
    }

    private byte[] digest(String reference) {
        return CryptoUtils.hmacSha256(hmacKey, reference.getBytes(StandardCharsets.US_ASCII));
    }
    private IssuedSession issue(UUID accountId, UUID appId, String method) {
        String reference=CryptoUtils.randomBase64UrlToken(random, 32);
        ApplicationAuthenticationSession session=new ApplicationAuthenticationSession(accountId,appId,digest(reference),method,Instant.now(clock).plus(ttl));
        sessions.save(session);
        return new IssuedSession(reference,session.getExpiresAt());
    }

}
