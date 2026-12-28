package com.savannah.identity.service;

import com.savannah.identity.entity.*;
import com.savannah.identity.repository.*;
import java.time.Clock;
import java.time.Instant;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.beans.factory.annotation.Value;

@Service
public class GoogleOidcRegistrationService {
    private final ApplicationOauthClientRepository clients;
    private final ApplicationRepository applications;
    private final IdentityUserRepository users;
    private final ApplicationAccountRepository accounts;
    private final ApplicationAccountAuthMethodRepository methods;
    private final ExternalIdentityRepository externalIdentities;
    private final SecurityAuditService audit;
    private final Clock clock;
    private final String expectedIssuer;

    public GoogleOidcRegistrationService(ApplicationOauthClientRepository clients, ApplicationRepository applications,
            IdentityUserRepository users, ApplicationAccountRepository accounts,
            ApplicationAccountAuthMethodRepository methods, ExternalIdentityRepository externalIdentities,
            SecurityAuditService audit, Clock clock,
            @Value("${identity.oidc.google.expected-issuer:https://accounts.google.com}") String expectedIssuer) {
        this.clients = clients;
        this.applications = applications;
        this.users = users;
        this.accounts = accounts;
        this.methods = methods;
        this.externalIdentities = externalIdentities;
        this.audit = audit;
        this.clock = clock;
        this.expectedIssuer = expectedIssuer;
    }

    public void validateClaims(String issuer, String subject, java.util.List<String> audiences, Object emailVerified,
            Instant expiresAt, String expectedAudience, Instant now) {
        if (issuer == null || !issuer.equals(expectedIssuer) || subject == null || subject.isBlank()
                || audiences == null || !audiences.contains(expectedAudience)
                || !Boolean.TRUE.equals(emailVerified) || expiresAt == null || !expiresAt.isAfter(now)) {
            throw new OAuth2AuthenticationException(new OAuth2Error("invalid_token"));
        }
    }

    @Transactional
    public ApplicationAccount register(String clientId, String issuer, String subject, String email,
            String displayName, boolean emailVerified) {
        return register(null, clientId, issuer, subject, email, displayName, emailVerified);
    }

    @Transactional
    public ApplicationAccount register(String applicationCode, String clientId, String issuer, String subject,
            String email, String displayName, boolean emailVerified) {
        Application application;
        if (applicationCode == null || applicationCode.isBlank()) {
            ApplicationOauthClient client = clients.findByClientId(clientId)
                    .filter(value -> value.getStatus() == EntityStatus.ACTIVE)
                    .orElseThrow(GoogleOidcRegistrationService::invalidLogin);
            application = applications.findById(client.getApplicationId())
                    .orElseThrow(GoogleOidcRegistrationService::invalidLogin);
        } else {
            application = applications.findByCode(applicationCode.trim())
                    .orElseThrow(GoogleOidcRegistrationService::invalidLogin);
        }
        if (application.getStatus() != EntityStatus.ACTIVE || !application.isGoogleOidcEnabled()) {
            throw invalidLogin();
        }
        if (!emailVerified || issuer == null || !issuer.equals(expectedIssuer)
                || subject == null || subject.isBlank() || email == null) {
            throw invalidLogin();
        }

        Instant now = Instant.now(clock);
        ExternalIdentity external = externalIdentities.findByIssuerAndSubject(issuer, subject).orElse(null);
        IdentityUser user;
        if (external != null) {
            if (external.getStatus() != EntityStatus.ACTIVE) throw invalidLogin();
            user = users.findById(external.getIdentityUserId()).orElseThrow(GoogleOidcRegistrationService::invalidLogin);
            if (user.getStatus() != EntityStatus.ACTIVE || !user.getEmail().equalsIgnoreCase(email)) throw invalidLogin();
        } else {
            user = users.findByEmail(email).orElse(null);
            if (user != null) {
                // Matching email does not prove that a provider subject belongs to this identity.
                throw invalidLogin();
            }
            user = users.save(new IdentityUser(email, displayName, null));
            user.verifyEmail(now);
            external = externalIdentities.save(new ExternalIdentity(user.getId(), issuer, subject, email, true, now));
        }

        IdentityUser resolvedUser = user;
        ApplicationAccount account = accounts.findByIdentityUserIdAndApplicationId(resolvedUser.getId(), application.getId())
                .orElseGet(() -> accounts.save(new ApplicationAccount(resolvedUser.getId(), application.getId(), now)));
        account.activateForGoogle(now);
        ApplicationAccountAuthMethod method = methods
                .findByApplicationAccountIdAndMethodType(account.getId(), com.savannah.identity.IdentityConstants.GOOGLE_OIDC)
                .orElseGet(() -> new ApplicationAccountAuthMethod(account.getId(), com.savannah.identity.IdentityConstants.GOOGLE_OIDC, EntityStatus.ACTIVE));
        method.activate();
        methods.save(method);
        audit.recordSystem(AuditEventType.REGISTRATION, AuditOutcome.SUCCESS, user.getId(), account.getId(),
                application.getId(), "google-oidc-registration");
        return account;
    }

    private static OAuth2AuthenticationException invalidLogin() {
        return new OAuth2AuthenticationException(new OAuth2Error("invalid_request"));
    }
}
