package com.savannah.identity.service.impl;
import com.savannah.identity.config.IdentityProperties;
import com.savannah.identity.service.*;
import java.util.UUID;


import com.savannah.identity.constant.IdentityConstants;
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
public class GoogleOidcRegistrationServiceImpl implements GoogleOidcRegistrationService {
    private final ChallengeService challengeService;
    private final AccountAccessService access;
    private final ExternalIdentityRepository externalIdentities;
    private final SecurityAuditService audit;
    private final Clock clock;
    private final String expectedIssuer;

    public GoogleOidcRegistrationServiceImpl(ExternalIdentityRepository externalIdentities, SecurityAuditService audit, Clock clock, IdentityProperties properties, AccountAccessService access, ChallengeService challengeService) {
        this.access = access;
        this.challengeService = challengeService;
        this.externalIdentities = externalIdentities;
        this.audit = audit;
        this.clock = clock;
        this.expectedIssuer = properties.oidc().google().expectedIssuer();
    }

    @Transactional(readOnly = true)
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
        var client = access.clients().findByClientId(clientId).filter(c -> c.getStatus() == EntityStatus.ACTIVE)
                .orElseThrow(() -> new GoogleProvisioningException(GoogleRedirectError.ACCOUNT_UNAVAILABLE));
        var app = access.applications().findById(client.getApplicationId())
                .orElseThrow(() -> new GoogleProvisioningException(GoogleRedirectError.ACCOUNT_UNAVAILABLE));
        return register(app.getCode(), clientId, issuer, subject, email, displayName, emailVerified);
    }

    @Transactional
    public ApplicationAccount register(String applicationCode, String clientId, String issuer, String subject,
                                       String email, String displayName, boolean emailVerified) {
        Application app = activeApplication(applicationCode);
        validateIdentity(app, issuer, subject, email, emailVerified);
        GoogleIdentity identity = new GoogleIdentity(issuer, subject, email.trim().toLowerCase(Locale.ROOT),
                displayName, clock.instant());
        ExternalIdentity external = externalIdentities.findByIssuerAndSubject(issuer, subject).orElse(null);
        IdentityUser user = resolveUser(app, external, identity.normalized());
        return provision(app, external, user, identity);
    }

    private Application activeApplication(String code) {
        Application app = code == null ? null : access.findApplicationByCode(code).orElse(null);
        if (app == null || app.getStatus() != EntityStatus.ACTIVE || !app.isGoogleOidcEnabled())
            throw denied(app, null, GoogleRedirectError.ACCOUNT_UNAVAILABLE);
        return app;
    }

    private void validateIdentity(Application app, String issuer, String subject, String email, boolean emailVerified) {
        if (!emailVerified || email == null || email.isBlank())
            throw denied(app, null, GoogleRedirectError.EMAIL_NOT_VERIFIED);
        if (!expectedIssuer.equals(issuer) || subject == null || subject.isBlank())
            throw denied(app, null, GoogleRedirectError.GOOGLE_AUTH_FAILED);
    }

    private IdentityUser resolveUser(Application app, ExternalIdentity external, String normalized) {
        if (external == null) return access.findUserByEmail(normalized).orElse(null);
        if (external.getStatus() != EntityStatus.ACTIVE)
            throw denied(app, external.getIdentityUserId(), GoogleRedirectError.ACCOUNT_UNAVAILABLE);
        return access.users().findById(external.getIdentityUserId())
                .orElseThrow(() -> denied(app, null, GoogleRedirectError.ACCOUNT_UNAVAILABLE));
    }

    private ApplicationAccount provision(Application app, ExternalIdentity external, IdentityUser user,
            GoogleIdentity identity) {
        boolean existing = user != null;
        ApplicationAccount account = existing
                ? access.findAccount(user.getId(), app.getId()).orElse(null) : null;
        boolean pending = account != null && account.getStatus() == ApplicationAccountStatus.PENDING_VERIFICATION;
        ensureLinkAllowed(app, user, external, account, pending);
        if (!existing) user = createUser(identity);
        if (user.getEmailVerifiedAt() == null) user.verifyEmail(identity.now());
        if (account == null)
            account = access.saveAccount(new ApplicationAccount(user.getId(), app.getId(), identity.now()));
        prepareAccount(user, account, pending, identity.now());
        ensureGoogleMethod(app, user, account);
        if (external == null) saveExternal(user, identity);
        auditProvision(app, user, account, external == null, existing);
        return account;
    }

    private void ensureLinkAllowed(Application app, IdentityUser user, ExternalIdentity external,
            ApplicationAccount account, boolean pending) {
        if (user == null) return;
        if (user.getStatus() != EntityStatus.ACTIVE)
            throw denied(app, user.getId(), GoogleRedirectError.ACCOUNT_UNAVAILABLE);
        boolean hasActiveAccount = access.accounts().findByIdentityUserId(user.getId()).stream()
                .anyMatch(candidate -> candidate.getStatus() == ApplicationAccountStatus.ACTIVE);
        boolean recoverable = pending && user.getEmailVerifiedAt() == null && !hasActiveAccount
                && !access.authMethods().hasActivePasswordAccount(user.getId());
        if (external == null && !recoverable) {
            audit.recordSystem(AuditEventType.GOOGLE_OIDC_LINK_REQUIRED, AuditOutcome.DENIED,
                    user.getId(), null, app.getId(), "google-account-link-required");
            throw new GoogleProvisioningException(GoogleRedirectError.ACCOUNT_LINK_REQUIRED);
        }
        if (account != null && account.getStatus() != ApplicationAccountStatus.ACTIVE && !pending)
            throw denied(app, user.getId(), GoogleRedirectError.ACCOUNT_UNAVAILABLE);
    }

    private IdentityUser createUser(GoogleIdentity identity) {
        String name = identity.displayName() == null || identity.displayName().isBlank()
                ? identity.normalized().substring(0, identity.normalized().indexOf('@')) : identity.displayName();
        return access.saveUser(new IdentityUser(identity.normalized(), name, null));
    }

    private void prepareAccount(IdentityUser user, ApplicationAccount account, boolean pending, Instant now) {
        if (pending) {
            challengeService.revokeActive(user.getId(), account.getId(), ChallengePurpose.ACCOUNT_ACTIVATION, now);
            access.authMethods().findByApplicationAccountIdAndMethodType(account.getId(), IdentityConstants.PASSWORD)
                    .ifPresent(ApplicationAccountAuthMethod::deactivate);
        }
        account.activateForGoogle(now);
    }

    private void ensureGoogleMethod(Application app, IdentityUser user, ApplicationAccount account) {
        var method = access.authMethods().findByApplicationAccountIdAndMethodType(account.getId(), IdentityConstants.GOOGLE_OIDC).orElse(null);
        if (method != null && method.getStatus() != EntityStatus.ACTIVE)
            throw denied(app, user.getId(), GoogleRedirectError.ACCOUNT_UNAVAILABLE);
        if (method == null)
            access.authMethods().save(new ApplicationAccountAuthMethod(account.getId(), IdentityConstants.GOOGLE_OIDC, EntityStatus.ACTIVE));
    }

    private void saveExternal(IdentityUser user, GoogleIdentity identity) {
        externalIdentities.save(new ExternalIdentity(user.getId(), identity.issuer(), identity.subject(),
                identity.normalized(), true, identity.now()));
    }

    private void auditProvision(Application app, IdentityUser user, ApplicationAccount account,
            boolean unlinked, boolean existing) {
        audit.recordSystem(unlinked && existing ? AuditEventType.GOOGLE_OIDC_PREHIJACK_RECOVERED
                        : AuditEventType.GOOGLE_OIDC_JIT_PROVISIONED, AuditOutcome.SUCCESS,
                user.getId(), account.getId(), app.getId(), "google-oidc-provisioned");
        log.info("Google provisioning completed for application {} account {}", app.getCode(), account.getId());
    }

    private record GoogleIdentity(String issuer, String subject, String normalized, String displayName, Instant now) { }


    private GoogleProvisioningException denied(Application app, UUID userId, GoogleRedirectError error) {
        log.info("Google provisioning denied with {}", error);
        audit.recordSystem(AuditEventType.GOOGLE_OIDC_FAILURE, AuditOutcome.DENIED, userId, null,
                app == null ? null : app.getId(), error.code());
        return new GoogleProvisioningException(error);
    }
}
