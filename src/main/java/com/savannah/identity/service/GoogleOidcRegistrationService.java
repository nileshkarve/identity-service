package com.savannah.identity.service;

import com.savannah.identity.IdentityConstants;
import com.savannah.identity.entity.Application;
import com.savannah.identity.entity.ApplicationAccount;
import com.savannah.identity.entity.ApplicationAccountAuthMethod;
import com.savannah.identity.entity.ApplicationAccountStatus;
import com.savannah.identity.entity.AuditEventType;
import com.savannah.identity.entity.AuditOutcome;
import com.savannah.identity.entity.ChallengePurpose;
import com.savannah.identity.entity.ChallengeStatus;
import com.savannah.identity.entity.EntityStatus;
import com.savannah.identity.entity.ExternalIdentity;
import com.savannah.identity.entity.IdentityUser;
import com.savannah.identity.repository.ApplicationAccountAuthMethodRepository;
import com.savannah.identity.repository.ApplicationAccountRepository;
import com.savannah.identity.repository.ApplicationOauthClientRepository;
import com.savannah.identity.repository.ApplicationRepository;
import com.savannah.identity.repository.ExternalIdentityRepository;
import com.savannah.identity.repository.IdentityChallengeRepository;
import com.savannah.identity.repository.IdentityUserRepository;
import com.savannah.identity.security.GoogleRedirectError;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Locale;

@Slf4j
@Service
public class GoogleOidcRegistrationService {
    private final ApplicationOauthClientRepository clients;
    private final ApplicationRepository applications;
    private final IdentityUserRepository users;
    private final ApplicationAccountRepository accounts;
    private final ApplicationAccountAuthMethodRepository methods;
    private final ExternalIdentityRepository externalIdentities;
    private final IdentityChallengeRepository challenges;
    private final SecurityAuditService audit;
    private final Clock clock;
    private final String expectedIssuer;

    public GoogleOidcRegistrationService(ApplicationOauthClientRepository clients, ApplicationRepository applications,
                                         IdentityUserRepository users, ApplicationAccountRepository accounts,
                                         ApplicationAccountAuthMethodRepository methods, ExternalIdentityRepository externalIdentities,
                                         IdentityChallengeRepository challenges, SecurityAuditService audit, Clock clock,
                                         @Value("${identity.oidc.google.expected-issuer:https://accounts.google.com}") String expectedIssuer) {
        this.clients = clients;
        this.applications = applications;
        this.users = users;
        this.accounts = accounts;
        this.methods = methods;
        this.externalIdentities = externalIdentities;
        this.challenges = challenges;
        this.audit = audit;
        this.clock = clock;
        this.expectedIssuer = expectedIssuer;
    }

    public void validateClaims(String issuer, String subject, List<String> audiences, Object emailVerified, Instant expiresAt, String expectedAudience, Instant now) {
        log.info("Validating Google OIDC claims");
        log.debug("Google claims issuerMatches={} subjectPresent={} audienceMatches={} emailVerified={} expiryValid={}",
                expectedIssuer.equals(issuer), subject != null && !subject.isBlank(),
                audiences != null && audiences.contains(expectedAudience),
                Boolean.TRUE.equals(emailVerified), expiresAt != null && expiresAt.isAfter(now));
        if (!Boolean.TRUE.equals(emailVerified)) {
            throw new OAuth2AuthenticationException(new OAuth2Error(GoogleRedirectError.EMAIL_NOT_VERIFIED.code()));
        }
        if (!expectedIssuer.equals(issuer) || subject == null || subject.isBlank()
                || audiences == null || !audiences.contains(expectedAudience)
                || expiresAt == null || !expiresAt.isAfter(now)) {
            throw new OAuth2AuthenticationException(new OAuth2Error("invalid_token"));
        }
        log.info("Google OIDC claims validated");
    }

    @Transactional
    public ApplicationAccount register(String clientId, String issuer, String subject, String email,
                                       String displayName, boolean emailVerified) {
        var client = clients.findByClientId(clientId).filter(c -> c.getStatus() == EntityStatus.ACTIVE)
                .orElseThrow(() -> new GoogleProvisioningException(GoogleRedirectError.ACCOUNT_UNAVAILABLE));
        var app = applications.findById(client.getApplicationId())
                .orElseThrow(() -> new GoogleProvisioningException(GoogleRedirectError.ACCOUNT_UNAVAILABLE));
        return register(app.getCode(), clientId, issuer, subject, email, displayName, emailVerified);
    }

    @Transactional
    public ApplicationAccount register(String applicationCode, String clientId, String issuer, String subject,
                                       String email, String displayName, boolean emailVerified) {
        log.info("Starting Google provisioning for application {}", applicationCode);
        Application app = applicationCode == null ? null : applications.findByCode(applicationCode).orElse(null);
        if (app == null || app.getStatus() != EntityStatus.ACTIVE || !app.isGoogleOidcEnabled()) {
            throw denied(app, null, GoogleRedirectError.ACCOUNT_UNAVAILABLE);
        }
        log.debug("Google email verified={} present={}", emailVerified, email != null && !email.isBlank());
        if (!emailVerified || email == null || email.isBlank()) {
            throw denied(app, null, GoogleRedirectError.EMAIL_NOT_VERIFIED);
        }
        if (!expectedIssuer.equals(issuer) || subject == null || subject.isBlank()) {
            throw denied(app, null, GoogleRedirectError.GOOGLE_AUTH_FAILED);
        }
        String normalized = email.trim().toLowerCase(Locale.ROOT);
        Instant now = clock.instant();
        ExternalIdentity external = externalIdentities.findByIssuerAndSubject(issuer, subject).orElse(null);
        boolean linked = external != null;
        IdentityUser user;
        if (linked) {
            if (external.getStatus() != EntityStatus.ACTIVE) {
                throw denied(app, external.getIdentityUserId(), GoogleRedirectError.ACCOUNT_UNAVAILABLE);
            }
            user = users.findById(external.getIdentityUserId()).orElseThrow(
                    () -> denied(app, null, GoogleRedirectError.ACCOUNT_UNAVAILABLE));
        } else {
            user = users.findByEmail(normalized).orElse(null);
        }
        boolean existing = user != null;
        if (existing && user.getStatus() != EntityStatus.ACTIVE) {
            throw denied(app, user.getId(), GoogleRedirectError.ACCOUNT_UNAVAILABLE);
        }
        ApplicationAccount account = existing
                ? accounts.findByIdentityUserIdAndApplicationId(user.getId(), app.getId()).orElse(null) : null;
        boolean pending = account != null && account.getStatus() == ApplicationAccountStatus.PENDING_VERIFICATION;
        boolean hasActiveAccount = existing && accounts.findByIdentityUserId(user.getId()).stream()
                .anyMatch(candidate -> candidate.getStatus() == ApplicationAccountStatus.ACTIVE);
        boolean preHijackRecoverable = pending
                && user.getEmailVerifiedAt() == null
                && !hasActiveAccount
                && !methods.hasActivePasswordAccount(user.getId());
        if (existing && !linked && !preHijackRecoverable) {
            audit.recordSystem(AuditEventType.GOOGLE_OIDC_LINK_REQUIRED, AuditOutcome.DENIED,
                    user.getId(), null, app.getId(), "google-account-link-required");
            throw new GoogleProvisioningException(GoogleRedirectError.ACCOUNT_LINK_REQUIRED);
        }
        if (account != null && account.getStatus() != ApplicationAccountStatus.ACTIVE
                && account.getStatus() != ApplicationAccountStatus.PENDING_VERIFICATION) {
            throw denied(app, user.getId(), GoogleRedirectError.ACCOUNT_UNAVAILABLE);
        }
        if (!existing) {
            String name = displayName == null || displayName.isBlank() ? normalized.substring(0, normalized.indexOf('@')) : displayName;
            user = users.save(new IdentityUser(normalized, name, null));
        }
        user.verifyEmail(now);
        if (account == null) {
            account = accounts.save(new ApplicationAccount(user.getId(), app.getId(), now));
        }
        if (pending) {
            challenges.findByIdentityUserIdAndApplicationAccountIdAndPurposeAndStatus(user.getId(), account.getId(),
                    ChallengePurpose.ACCOUNT_ACTIVATION, ChallengeStatus.ACTIVE).forEach(c -> c.revoke(now));
            methods.findByApplicationAccountIdAndMethodType(account.getId(), IdentityConstants.PASSWORD)
                    .ifPresent(ApplicationAccountAuthMethod::deactivate);
        }
        account.activateForGoogle(now);
        var method = methods.findByApplicationAccountIdAndMethodType(account.getId(), IdentityConstants.GOOGLE_OIDC).orElse(null);
        if (method != null && method.getStatus() != EntityStatus.ACTIVE) {
            throw denied(app, user.getId(), GoogleRedirectError.ACCOUNT_UNAVAILABLE);
        }
        if (method == null) {
            methods.save(new ApplicationAccountAuthMethod(account.getId(), IdentityConstants.GOOGLE_OIDC, EntityStatus.ACTIVE));
        }
        if (!linked) {
            externalIdentities.save(new ExternalIdentity(user.getId(), issuer, subject, normalized, true, now));
        }
        audit.recordSystem(!linked && existing ? AuditEventType.GOOGLE_OIDC_PREHIJACK_RECOVERED
                        : AuditEventType.GOOGLE_OIDC_JIT_PROVISIONED, AuditOutcome.SUCCESS,
                user.getId(), account.getId(), app.getId(), "google-oidc-provisioned");
        log.info("Google provisioning completed for application {} account {}", app.getCode(), account.getId());
        return account;
    }

    private GoogleProvisioningException denied(Application app, java.util.UUID userId, GoogleRedirectError error) {
        log.info("Google provisioning denied with {}", error);
        audit.recordSystem(AuditEventType.GOOGLE_OIDC_FAILURE, AuditOutcome.DENIED, userId, null,
                app == null ? null : app.getId(), error.code());
        return new GoogleProvisioningException(error);
    }
}
