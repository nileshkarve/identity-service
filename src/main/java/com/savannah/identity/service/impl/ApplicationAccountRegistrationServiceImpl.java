package com.savannah.identity.service.impl;
import com.savannah.identity.config.IdentityProperties;
import com.savannah.identity.service.ApplicationAccountRegistrationService;
import com.savannah.identity.service.AccountAccessService;
import com.savannah.identity.service.ChallengeService;
import com.savannah.identity.service.IdempotencyCoordinator;
import com.savannah.identity.service.IdempotencyAcquireRaceException;
import com.savannah.identity.service.IdempotencyConflictException;
import com.savannah.identity.service.IdentityEmailService;
import com.savannah.identity.service.RegistrationCooldownException;
import com.savannah.identity.service.RegistrationFingerprint;
import com.savannah.identity.service.SecurityAuditService;
import com.savannah.identity.util.JsonUtils;
import com.savannah.identity.constant.IdentityConstants;

import com.savannah.identity.dto.RegistrationRequest;
import lombok.extern.slf4j.Slf4j;
import com.savannah.identity.entity.Application;
import com.savannah.identity.entity.ApplicationAccount;
import com.savannah.identity.entity.ApplicationAccountAuthMethod;
import com.savannah.identity.entity.ApplicationAccountStatus;
import com.savannah.identity.entity.ApplicationOauthClient;
import com.savannah.identity.entity.AuditEventType;
import com.savannah.identity.entity.AuditOutcome;
import com.savannah.identity.entity.ChallengePurpose;
import com.savannah.identity.entity.EntityStatus;
import com.savannah.identity.entity.IdentityChallenge;
import com.savannah.identity.entity.IdentityUser;
import java.time.Duration;
import java.time.Instant;
import java.util.Locale;

import org.springframework.security.access.AccessDeniedException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Slf4j
@Service
public class ApplicationAccountRegistrationServiceImpl implements ApplicationAccountRegistrationService {
    private final ChallengeService challengeService;
    private final AccountAccessService access;
    private static final Duration COOLDOWN = Duration.ofMinutes(1);
    private final IdentityEmailService email;
    private final SecurityAuditService audit;
    private final IdempotencyCoordinator idempotency;
    private final RegistrationFingerprint fingerprints;
    private final Duration activationTtl;
    public ApplicationAccountRegistrationServiceImpl(IdentityEmailService email, SecurityAuditService audit, IdempotencyCoordinator idempotency, RegistrationFingerprint fingerprints, IdentityProperties properties, AccountAccessService access, ChallengeService challengeService) {
        this.access = access;
        this.challengeService = challengeService;
        this.email = email;
        this.audit = audit;
        this.idempotency = idempotency;
        this.fingerprints = fingerprints;
        this.activationTtl = properties.activation().tokenTtl();
    }

    /**
     * Registers a password account for the application mapped to an authenticated BFF client.
     * Idempotency claims, account creation, activation email delivery, and the saved response
     * are coordinated so retries cannot create duplicate accounts or send duplicate mail.
     *
     * @param authenticatedClientId registered OAuth client identifier from the authenticated request
     * @param key client-supplied idempotency key
     * @param request validated identity metadata; no password is accepted here
     * @return the HTTP status and serialized registration receipt to return to the BFF
     * @throws IllegalArgumentException when the key or registration method is invalid
     * @throws AccessDeniedException when the client or mapped application is inactive
     */
    @Transactional
    public RegistrationResult register(String authenticatedClientId, String key, RegistrationRequest request) {
        validateRequest(key, request);
        Application application = applicationFor(authenticatedClientId);
        String normalizedEmail = request.email().trim().toLowerCase(Locale.ROOT);
        IdempotencyCoordinator.Decision decision = beginDecision(application, authenticatedClientId,
                key, fingerprints.create(normalizedEmail, request.displayName(), request.mobileNumber(), request.authMethod()));
        if (decision.kind() == IdempotencyCoordinator.Kind.REPLAY)
            return new RegistrationResult(decision.responseStatus(), decision.responseBody());
        if (decision.kind() == IdempotencyCoordinator.Kind.IN_PROGRESS)
            throw new IdempotencyConflictException("A request with this idempotency key is still in progress");
        return registerAcquired(application, request, normalizedEmail, decision);
    }

    private void validateRequest(String key, RegistrationRequest request) {
        log.info("Starting application registration");
        if (key == null || key.isBlank() || key.length() > 255)
            throw new IllegalArgumentException("A valid Idempotency-Key header is required");
        if (!IdentityConstants.PASSWORD.equals(request.authMethod()))
            throw new IllegalArgumentException("Only PASSWORD registration is supported by this endpoint");
    }

    private Application applicationFor(String clientId) {
        ApplicationOauthClient client = access.clients().findByClientId(clientId)
                .filter(value -> value.getStatus() == EntityStatus.ACTIVE
                        && IdentityConstants.CLIENT_TYPE_CONFIDENTIAL_BFF.equalsIgnoreCase(value.getClientType()))
                .orElseThrow(() -> new AccessDeniedException("Authenticated caller is not an active application client"));
        return access.applications().findById(client.getApplicationId())
                .filter(value -> value.getStatus() == EntityStatus.ACTIVE)
                .orElseThrow(() -> new AccessDeniedException("Application client is not active"));
    }

    private IdempotencyCoordinator.Decision beginDecision(Application application, String clientId,
            String key, byte[] fingerprint) {
        try {
            return idempotency.begin(application.getId(), clientId, "APPLICATION_ACCOUNT_REGISTRATION", key, fingerprint);
        } catch (IdempotencyAcquireRaceException concurrentFirstRequest) {
            return idempotency.begin(application.getId(), clientId, "APPLICATION_ACCOUNT_REGISTRATION", key, fingerprint);
        }
    }

    private RegistrationResult registerAcquired(Application application, RegistrationRequest request,
            String normalizedEmail, IdempotencyCoordinator.Decision decision) {
        try {
            Instant now = Instant.now(challengeService.clock());
            IdentityUser user = activeUser(normalizedEmail, request, application);
            ApplicationAccount account = accountFor(user, application, now);
            String token = issueChallenge(user, account, now);
            access.accounts().flush();
            email.send(user.getEmail(), token, application.getActivationUrl());
            audit.recordSystem(AuditEventType.REGISTRATION, AuditOutcome.SUCCESS, user.getId(),
                    account.getId(), application.getId(), "password-registration");
            return committedReceipt(application, account, decision);
        } catch (RuntimeException failure) {
            idempotency.fail(decision);
            throw failure;
        }
    }

    private IdentityUser activeUser(String normalizedEmail, RegistrationRequest request, Application application) {
        IdentityUser user = access.findUserByEmail(normalizedEmail)
                .orElseGet(() -> access.saveUser(new IdentityUser(normalizedEmail, request.displayName(), request.mobileNumber())));
        if (user.getStatus() != EntityStatus.ACTIVE) {
            audit.recordSystem(AuditEventType.REGISTRATION, AuditOutcome.DENIED, user.getId(), null,
                    application.getId(), "identity-unavailable");
            throw new IllegalStateException("Identity is not available for registration");
        }
        return user;
    }

    private ApplicationAccount accountFor(IdentityUser user, Application application, Instant now) {
        ApplicationAccount account = access.findAccount(user.getId(), application.getId()).orElse(null);
        if (account != null) {
            preparePendingAccount(user, application, account, now);
            return account;
        }
        ApplicationAccount created = access.saveAccount(new ApplicationAccount(user.getId(), application.getId(), now));
        access.authMethods().save(new ApplicationAccountAuthMethod(created.getId(), IdentityConstants.PASSWORD, EntityStatus.DISABLED));
        return created;
    }

    private void preparePendingAccount(IdentityUser user, Application application, ApplicationAccount account, Instant now) {
        if (account.getStatus() != ApplicationAccountStatus.PENDING_VERIFICATION) {
            audit.recordSystem(AuditEventType.REGISTRATION, AuditOutcome.DENIED, user.getId(), account.getId(),
                    application.getId(), "account-unavailable");
            throw new IllegalStateException("An account already exists for this application");
        }
        enforceCooldown(account, now);
        challengeService.revokeActive(user.getId(), account.getId(), ChallengePurpose.ACCOUNT_ACTIVATION, now);
    }

    private void enforceCooldown(ApplicationAccount account, Instant now) {
        IdentityChallenge latest = challengeService.findLatest(account.getId(), ChallengePurpose.ACCOUNT_ACTIVATION).orElse(null);
        Instant eligible = latest == null ? now : latest.getCreatedAt().plus(COOLDOWN);
        if (now.isBefore(eligible)) {
            long seconds = Math.max(1, (Duration.between(now, eligible).toMillis() + 999) / 1000);
            throw new RegistrationCooldownException(seconds);
        }
    }

    private String issueChallenge(IdentityUser user, ApplicationAccount account, Instant now) {
        String token = challengeService.createToken();
        challengeService.repository().save(new IdentityChallenge(user.getId(), account.getId(), ChallengePurpose.ACCOUNT_ACTIVATION,
                user.getEmail(), challengeService.hash(token), now.plus(activationTtl)));
        return token;
    }

    private RegistrationResult committedReceipt(Application application, ApplicationAccount account,
            IdempotencyCoordinator.Decision decision) {
        String body = JsonUtils.registrationResponse(new RegistrationReceipt(account.getId(), ApplicationAccountStatus.PENDING_VERIFICATION, "PENDING"));
        idempotency.complete(decision, 202, body);
        log.info("Registration prepared for application {} account {}", application.getCode(), account.getId());
        return new RegistrationResult(202, body);
    }




}
