package com.savannah.identity.service;

import com.savannah.identity.domain.Application;
import com.savannah.identity.domain.ApplicationAccount;
import com.savannah.identity.domain.ApplicationAccountAuthMethod;
import com.savannah.identity.domain.ApplicationAccountStatus;
import com.savannah.identity.domain.ApplicationAuthenticationSession;
import com.savannah.identity.domain.EntityStatus;
import com.savannah.identity.domain.IdentityUser;
import com.savannah.identity.repository.ApplicationAccountAuthMethodRepository;
import com.savannah.identity.repository.ApplicationAccountRepository;
import com.savannah.identity.repository.ApplicationAuthenticationSessionRepository;
import com.savannah.identity.repository.ApplicationRepository;
import com.savannah.identity.repository.IdentityUserRepository;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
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
public class ApplicationAuthenticationSessionService {
    private final ApplicationPasswordService passwords;
    private final ApplicationRepository applications;
    private final ApplicationAccountRepository accounts;
    private final ApplicationAccountAuthMethodRepository methods;
    private final ApplicationAuthenticationSessionRepository sessions;
    private final IdentityUserRepository users;
    private final byte[] hmacKey;
    private final Duration ttl;
    private final SecureRandom random = new SecureRandom();

    public ApplicationAuthenticationSessionService(ApplicationPasswordService passwords, ApplicationRepository applications,
            ApplicationAccountRepository accounts, ApplicationAccountAuthMethodRepository methods,
            ApplicationAuthenticationSessionRepository sessions, IdentityUserRepository users,
            @Value("${identity.app-session.hmac-key}") String configuredKey,
            @Value("${identity.app-session.ttl:PT8H}") Duration ttl) {
        this.passwords = passwords;
        this.applications = applications;
        this.accounts = accounts;
        this.methods = methods;
        this.sessions = sessions;
        this.users = users;
        try { this.hmacKey = Base64.getDecoder().decode(configuredKey); }
        catch (RuntimeException ex) { throw new IllegalStateException("IDENTITY_APP_SESSION_HMAC_KEY must be base64 encoded", ex); }
        if (this.hmacKey.length < 32) throw new IllegalStateException("IDENTITY_APP_SESSION_HMAC_KEY must contain at least 32 bytes");
        this.ttl = ttl;
    }

    @Transactional
    public IssuedSession authenticate(String email, String appCode, String password, String sourceIp) {
        passwords.authenticate(email, appCode, password, sourceIp);
        IdentityUser user = users.findByEmailIgnoreCase(email).orElseThrow(() -> new BadCredentialsException("Invalid credentials"));
        Application app = applications.findByCode(appCode).orElseThrow(() -> new BadCredentialsException("Invalid credentials"));
        ApplicationAccount account = accounts.findByIdentityUserIdAndApplicationId(user.getId(), app.getId())
                .filter(a -> a.getStatus() == ApplicationAccountStatus.ACTIVE)
                .orElseThrow(() -> new BadCredentialsException("Application account is unavailable"));
        ApplicationAccountAuthMethod method = methods.findByApplicationAccountIdAndMethodType(account.getId(), "PASSWORD")
                .filter(m -> m.getStatus() == EntityStatus.ACTIVE)
                .orElseThrow(() -> new BadCredentialsException("Password authentication is unavailable"));
        return issue(account.getId(), app.getId(), method.getMethodType());
    }

    @Transactional
    public IssuedSession federated(UUID accountId, UUID appId) {
        ApplicationAccount account=accounts.findById(accountId).filter(a->a.getApplicationId().equals(appId))
                .filter(a->a.getStatus()==ApplicationAccountStatus.ACTIVE).orElseThrow(()->new BadCredentialsException("Application account is unavailable"));
        ApplicationAccountAuthMethod method=methods.findByApplicationAccountIdAndMethodType(accountId,"GOOGLE_OIDC")
                .filter(m->m.getStatus()==EntityStatus.ACTIVE).orElseThrow(()->new BadCredentialsException("Federated authentication is unavailable"));
        return issue(accountId, appId, method.getMethodType());
    }

    @Transactional
    public ApplicationAuthenticationSession resolve(String reference, UUID appId) {
        if (reference == null || reference.isBlank()) return null;
        ApplicationAuthenticationSession session = sessions.findByApplicationIdAndSessionReferenceHash(appId, digest(reference)).orElse(null);
        Instant now = Instant.now();
        if (session == null || !session.isUsableAt(now)) return null;
        ApplicationAccount account = accounts.findById(session.getApplicationAccountId()).filter(a -> a.getApplicationId().equals(appId))
                .filter(a -> a.getStatus() == ApplicationAccountStatus.ACTIVE).orElse(null);
        if (account == null) return null;
        IdentityUser user = users.findById(account.getIdentityUserId()).filter(u -> u.getStatus() == EntityStatus.ACTIVE).orElse(null);
        ApplicationAccountAuthMethod method = methods.findByApplicationAccountIdAndMethodType(account.getId(), session.getAuthMethod())
                .filter(m -> m.getStatus() == EntityStatus.ACTIVE).orElse(null);
        if (user == null || method == null) return null;
        session.touch(now);
        return session;
    }

    @Transactional
    public boolean revoke(String reference, UUID appId) {
        ApplicationAuthenticationSession session = resolve(reference, appId);
        if (session == null) return false;
        session.revoke(Instant.now()); return true;
    }

    private byte[] digest(String reference) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(hmacKey, "HmacSHA256"));
            return mac.doFinal(reference.getBytes(StandardCharsets.US_ASCII));
        } catch (Exception ex) { throw new IllegalStateException("Unable to hash application context reference", ex); }
    }
    private IssuedSession issue(UUID accountId, UUID appId, String method) {
        byte[] value=new byte[32];
        random.nextBytes(value);
        String reference=Base64.getUrlEncoder().withoutPadding().encodeToString(value);
        ApplicationAuthenticationSession session=new ApplicationAuthenticationSession(accountId,appId,digest(reference),method,Instant.now().plus(ttl));
        sessions.save(session);
        return new IssuedSession(reference,session.getExpiresAt());
    }
    public record IssuedSession(String reference, Instant expiresAt) { }
}
