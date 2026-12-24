package com.savannah.identity.service;

import com.savannah.identity.domain.*;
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

    @Transactional
    public ApplicationAccount register(String clientId, String issuer, String subject, String email, String displayName,
            boolean emailVerified) {
        ApplicationOauthClient client = clients.findByClientId(clientId)
                .filter(value -> value.getStatus() == EntityStatus.ACTIVE)
                .orElseThrow(GoogleOidcRegistrationService::invalidLogin);
        Application application = applications.findById(client.getApplicationId())
                .filter(value -> value.getStatus() == EntityStatus.ACTIVE && value.isGoogleOidcEnabled())
                .orElseThrow(GoogleOidcRegistrationService::invalidLogin);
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
            user = users.findByEmailIgnoreCase(email).orElse(null);
            if (user != null) {
                // Matching email does not prove that a provider subject belongs to this identity.
                throw invalidLogin();
            }
            user = users.save(new IdentityUser(email, displayName, null));
            user.verifyEmail(now);
            external = externalIdentities.save(new ExternalIdentity(user.getId(), issuer, subject, email, true, now));
        }

        var existingAccount = accounts.findByIdentityUserIdAndApplicationId(user.getId(), application.getId());
        ApplicationAccount account = existingAccount.isPresent() ? existingAccount.get()
                : accounts.save(new ApplicationAccount(user.getId(), application.getId(), now));
        account.activateForGoogle(now);
        ApplicationAccountAuthMethod method = methods
                .findByApplicationAccountIdAndMethodType(account.getId(), "GOOGLE_OIDC")
                .orElseGet(() -> new ApplicationAccountAuthMethod(account.getId(), "GOOGLE_OIDC", EntityStatus.ACTIVE));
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
