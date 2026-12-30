package com.savannah.identity.service;

import com.savannah.identity.dto.RegistrationRequest;
import lombok.extern.slf4j.Slf4j;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.ObjectMapper;
import com.savannah.identity.entity.*;
import com.savannah.identity.repository.*;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import java.util.Locale;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;

@Slf4j
@Service
public class ApplicationAccountRegistrationService {
    private static final Duration COOLDOWN = Duration.ofMinutes(1);
    private final ApplicationOauthClientRepository clients;
    private final ApplicationRepository applications;
    private final IdentityUserRepository users;
    private final ApplicationAccountRepository accounts;
    private final IdentityChallengeRepository challenges;
    private final ApplicationAccountAuthMethodRepository authMethods;
    private final ChallengeTokenService tokens;
    private final IdentityEmailService email;
    private final SecurityAuditService audit;
    private final IdempotencyCoordinator idempotency;
    private final RegistrationFingerprint fingerprints;
    private final ObjectMapper mapper;
    private final Clock clock;
    private final Duration activationTtl;
    private final ApplicationUrlValidator applicationUrlValidator;

    public ApplicationAccountRegistrationService(ApplicationOauthClientRepository clients,
                                                 ApplicationRepository applications, IdentityUserRepository users,
                                                 ApplicationAccountRepository accounts, IdentityChallengeRepository challenges,
                                                 ApplicationAccountAuthMethodRepository authMethods, ChallengeTokenService tokens,
                                                 IdentityEmailService email, SecurityAuditService audit,
                                                 IdempotencyCoordinator idempotency, RegistrationFingerprint fingerprints,
                                                 ObjectMapper mapper, Clock clock,
                                                 @Value("${identity.activation.token-ttl:PT24H}") Duration activationTtl, ApplicationUrlValidator applicationUrlValidator) {
        this.clients = clients;
        this.applications = applications;
        this.users = users;
        this.accounts = accounts;
        this.challenges = challenges;
        this.authMethods = authMethods;
        this.tokens = tokens;
        this.email = email;
        this.audit = audit;
        this.idempotency = idempotency;
        this.fingerprints = fingerprints;
        this.mapper = mapper;
        this.clock = clock;
        this.activationTtl = activationTtl;
        this.applicationUrlValidator = applicationUrlValidator;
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
        log.info("Starting application registration for client {}", authenticatedClientId);
        log.debug("Registration key present={}", key != null && !key.isBlank());
        if (key == null || key.isBlank() || key.length() > 255) {
            throw new IllegalArgumentException("A valid Idempotency-Key header is required");
        }
        if (!com.savannah.identity.IdentityConstants.PASSWORD.equals(request.authMethod())) {
            throw new IllegalArgumentException("Only PASSWORD registration is supported by this endpoint");
        }
        ApplicationOauthClient client = clients.findByClientId(authenticatedClientId)
                .filter(value -> value.getStatus() == EntityStatus.ACTIVE
                        && "CONFIDENTIAL_BFF".equalsIgnoreCase(value.getClientType()))
                .orElseThrow(() -> new AccessDeniedException("Authenticated caller is not an active application client"));
        Application application = applications.findById(client.getApplicationId())
                .filter(value -> value.getStatus() == EntityStatus.ACTIVE)
                .orElseThrow(() -> new AccessDeniedException("Application client is not active"));
        String normalizedEmail = request.email().trim().toLowerCase(Locale.ROOT);
        byte[] fingerprint = fingerprints.create(normalizedEmail, request.displayName(),
                request.mobileNumber(), request.authMethod());
        IdempotencyCoordinator.Decision decision;
        try {
            decision = idempotency.begin(application.getId(), authenticatedClientId,
                    "APPLICATION_ACCOUNT_REGISTRATION", key, fingerprint);
        } catch (IdempotencyAcquireRaceException concurrentFirstRequest) {
            // The competing insert has committed by the time REQUIRES_NEW returns the race.
            decision = idempotency.begin(application.getId(), authenticatedClientId,
                    "APPLICATION_ACCOUNT_REGISTRATION", key, fingerprint);
        }
        if (decision.kind() == IdempotencyCoordinator.Kind.REPLAY) {
            log.info("Replaying registration for application {}", application.getCode());
            return new RegistrationResult(decision.responseStatus(), decision.responseBody());
        }
        if (decision.kind() == IdempotencyCoordinator.Kind.IN_PROGRESS) {
            throw new IdempotencyConflictException("A request with this idempotency key is still in progress");
        }
        try {
            Instant now = Instant.now(clock);
            IdentityUser user = users.findByEmail(normalizedEmail)
                    .orElseGet(() -> users.save(new IdentityUser(normalizedEmail, request.displayName(), request.mobileNumber())));
            log.debug("Registration identity {} status {}", user.getId(), user.getStatus());
            if (user.getStatus() != EntityStatus.ACTIVE) {
                audit.recordSystem(AuditEventType.REGISTRATION, AuditOutcome.DENIED, user.getId(), null,
                        application.getId(), "identity-unavailable");
                throw new IllegalStateException("Identity is not available for registration");
            }
            ApplicationAccount account = accounts.findByIdentityUserIdAndApplicationId(user.getId(), application.getId()).orElse(null);
            log.debug("Registration account present={} status={}", account != null, account == null ? null : account.getStatus());
            if (account != null) {
                if (account.getStatus() != ApplicationAccountStatus.PENDING_VERIFICATION) {
                    audit.recordSystem(AuditEventType.REGISTRATION, AuditOutcome.DENIED, user.getId(), account.getId(),
                            application.getId(), "account-unavailable");
                    throw new IllegalStateException("An account already exists for this application");
                }
                IdentityChallenge latest = challenges.findFirstByApplicationAccountIdAndPurposeOrderByCreatedAtDesc(
                        account.getId(), ChallengePurpose.ACCOUNT_ACTIVATION).orElse(null);
                Instant eligible = latest == null ? now : latest.getCreatedAt().plus(COOLDOWN);
                log.debug("Registration cooldown eligible={} now={}", eligible, now);
                if (now.isBefore(eligible)) {
                    long seconds = Math.max(1, (Duration.between(now, eligible).toMillis() + 999) / 1000);
                    throw new RegistrationCooldownException(seconds);
                }
                UUID accountId = account.getId();
                challenges.findByIdentityUserIdAndApplicationAccountIdAndPurposeAndStatus(
                        user.getId(), accountId, ChallengePurpose.ACCOUNT_ACTIVATION, ChallengeStatus.ACTIVE)
                        .forEach(challenge -> challenge.revoke(now));
            } else {
                account = accounts.save(new ApplicationAccount(user.getId(), application.getId(), now));
                authMethods.save(new ApplicationAccountAuthMethod(account.getId(), com.savannah.identity.IdentityConstants.PASSWORD, EntityStatus.DISABLED));
            }
            String token = tokens.createToken();
            challenges.save(new IdentityChallenge(user.getId(), account.getId(), ChallengePurpose.ACCOUNT_ACTIVATION,
                    user.getEmail(), tokens.hash(token), now.plus(activationTtl)));
            applicationUrlValidator.validateApplicationEmailActivationUrl(application.getActivationUrl());
            email.send(user.getEmail(), token, application.getActivationUrl());
            audit.recordSystem(AuditEventType.REGISTRATION, AuditOutcome.SUCCESS, user.getId(),
                    account.getId(), application.getId(), "password-registration");
            String body = json(new RegistrationReceipt(account.getId(), ApplicationAccountStatus.PENDING_VERIFICATION, true));
            UUID recordId = decision.recordId();
            TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
                @Override
                public void afterCommit() {
                    idempotency.complete(recordId, 202, body);
                }
            });
            log.info("Registration prepared for application {} account {}", application.getCode(), account.getId());
            return new RegistrationResult(202, body);
        } catch (RuntimeException failure) {
            idempotency.fail(decision.recordId());
            throw failure;
        }
    }

    private String json(Object value) {
        try {
            return mapper.writeValueAsString(value);
        } catch (JacksonException ex) {
            throw new IllegalStateException("Registration response could not be serialized", ex);
        }
    }

    public record RegistrationReceipt(UUID applicationAccountId, ApplicationAccountStatus status,
            boolean activationEmailSent) {}
    public record RegistrationResult(int status, String body) {}
}
