package com.savannah.identity.service;

import com.savannah.identity.entity.Application;
import com.savannah.identity.entity.ApplicationAccount;
import com.savannah.identity.entity.ApplicationAccountStatus;
import com.savannah.identity.entity.ApplicationPasswordCredential;
import com.savannah.identity.entity.AuditEventType;
import com.savannah.identity.entity.AuditOutcome;
import com.savannah.identity.entity.ChallengePurpose;
import com.savannah.identity.entity.EntityStatus;
import com.savannah.identity.entity.IdentityChallenge;
import com.savannah.identity.entity.IdentityUser;
import com.savannah.identity.repository.ApplicationAccountAuthMethodRepository;
import com.savannah.identity.repository.ApplicationAccountRepository;
import com.savannah.identity.repository.ApplicationPasswordCredentialRepository;
import com.savannah.identity.repository.ApplicationRepository;
import com.savannah.identity.repository.IdentityChallengeRepository;
import com.savannah.identity.repository.IdentityUserRepository;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;

@Service
public class ApplicationPasswordService {

    private final IdentityUserRepository users;
    private final ApplicationRepository applications;
    private final ApplicationAccountRepository accounts;
    private final ApplicationPasswordCredentialRepository credentials;
    private final ApplicationAccountAuthMethodRepository authMethods;
    private final IdentityChallengeRepository challenges;
    private final ChallengeTokenService tokens;
    private final IdentityEmailService mail;
    private final PasswordEncoder passwordEncoder;
    private final SecurityAuditService audit;
    private final AccountLoginRateLimiter rateLimiter;
    private final Clock clock;
    private final Duration resetTtl;
    private final int lockThreshold;
    private final Duration baseLockDuration;
    private final ApplicationUrlValidator applicationUrlValidator;

    public ApplicationPasswordService(
            IdentityUserRepository users,
            ApplicationRepository applications,
            ApplicationAccountRepository accounts,
            ApplicationPasswordCredentialRepository credentials,
            ApplicationAccountAuthMethodRepository authMethods,
            IdentityChallengeRepository challenges,
            ChallengeTokenService tokens,
            IdentityEmailService mail,
            PasswordEncoder passwordEncoder,
            SecurityAuditService audit,
            AccountLoginRateLimiter rateLimiter,
            Clock clock,
            @Value("${identity.password.reset-ttl:PT15M}") Duration resetTtl,
            @Value("${identity.password.lock-threshold:5}") int lockThreshold,
            @Value("${identity.password.base-lock-duration:PT1M}") Duration baseLockDuration, ApplicationUrlValidator applicationUrlValidator) {
        this.users = users;
        this.applications = applications;
        this.accounts = accounts;
        this.credentials = credentials;
        this.authMethods = authMethods;
        this.challenges = challenges;
        this.tokens = tokens;
        this.mail = mail;
        this.passwordEncoder = passwordEncoder;
        this.audit = audit;
        this.rateLimiter = rateLimiter;
        this.clock = clock;
        this.resetTtl = resetTtl;
        this.lockThreshold = lockThreshold;
        this.baseLockDuration = baseLockDuration;
        this.applicationUrlValidator = applicationUrlValidator;
    }

    /**
     * Creates a one-time reset challenge for an eligible active application account.
     * Invalid and unknown account data returns without disclosing account existence.
     *
     * @param email global identity email as supplied by the caller
     * @param applicationCode application whose credential may be reset
     */
    @Transactional
    public void requestReset(String email, String applicationCode) {
        if (email == null || email.isBlank() || !email.equals(email.trim())
                || applicationCode == null || applicationCode.isBlank()) {
            return;
        }
        IdentityUser user = users.findByEmail(email).orElse(null);
        Application application = applications.findByCode(applicationCode).orElse(null);
        if (user == null || application == null || user.getStatus() != EntityStatus.ACTIVE
                || application.getStatus() != EntityStatus.ACTIVE) {
            return;
        }
        ApplicationAccount account = accounts.findByIdentityUserIdAndApplicationId(user.getId(), application.getId())
                .orElse(null);
        if (account == null || account.getStatus() != ApplicationAccountStatus.ACTIVE) {
            return;
        }

        Instant now = Instant.now(clock);
        challenges.findByIdentityUserIdAndApplicationAccountIdAndPurposeAndStatus(
                        user.getId(), account.getId(), ChallengePurpose.PASSWORD_RESET,
                        com.savannah.identity.entity.ChallengeStatus.ACTIVE)
                .forEach(previous -> previous.revoke(now));

        String rawToken = tokens.createToken();
        IdentityChallenge challenge = new IdentityChallenge(
                user.getId(), account.getId(), ChallengePurpose.PASSWORD_RESET,
                user.getEmail(), tokens.hash(rawToken), now.plus(resetTtl));
        challenges.save(challenge);
        applicationUrlValidator.validateApplicationEmailActivationUrl(application.getPasswordResetUrl());
        mail.sendPasswordReset(user.getEmail(), rawToken, application.getPasswordResetUrl());
        audit.recordSystem(AuditEventType.PASSWORD_RESET_REQUESTED, AuditOutcome.SUCCESS,
                user.getId(), account.getId(), application.getId(), "password-reset-requested");
    }

    /**
     * Redeems a reset token and replaces the credential for its bound application account.
     *
     * @param rawToken one-time reset token from the email link
     * @param newPassword proposed replacement password
     * @return {@code true} when the challenge is consumed and the credential is updated
     */
    @Transactional
    public boolean completeReset(String rawToken, String newPassword) {
        if (rawToken == null || rawToken.isBlank()) return false;
        Instant now = Instant.now(clock);
        IdentityChallenge challenge = challenges.findByTokenHashForUpdate(tokens.hash(rawToken)).orElse(null);
        if (challenge == null || challenge.getPurpose() != ChallengePurpose.PASSWORD_RESET) {
            return false;
        }
        challenge.expireIfNeeded(now);
        if (!challenge.isRedeemable(now)) return false;
        if (!validPassword(newPassword)) {
            challenge.recordFailedAttempt(now);
            return false;
        }
        ApplicationAccount account = accounts.findById(challenge.getApplicationAccountId()).orElse(null);
        IdentityUser user = users.findById(challenge.getIdentityUserId()).orElse(null);
        if (account == null || user == null
                || account.getStatus() != ApplicationAccountStatus.ACTIVE
                || user.getStatus() != EntityStatus.ACTIVE) {
            return false;
        }
        replaceCredential(account, passwordEncoder.encode(newPassword), now);
        challenge.consume(now);
        authMethods.findByApplicationAccountIdAndMethodType(account.getId(), com.savannah.identity.IdentityConstants.PASSWORD)
                .ifPresent(method -> {
                    method.activate();
                    authMethods.save(method);
                });
        account.resetFailedLogins();
        accounts.save(account);
        audit.recordSystem(AuditEventType.PASSWORD_RESET_COMPLETED, AuditOutcome.SUCCESS,
                user.getId(), account.getId(), account.getApplicationId(), "password-reset-completed");
        return true;
    }

    /**
     * Changes a password after verifying ownership, account state, and the current password.
     *
     * @param authenticatedEmail email resolved from the authenticated principal
     * @param applicationAccountId application account whose credential is changed
     * @param currentPassword current plaintext password supplied for verification
     * @param newPassword replacement plaintext password
     * @throws BadCredentialsException when the identity, account, or current password is invalid
     */
    @Transactional
    public void changePassword(
            String authenticatedEmail,
            UUID applicationAccountId,
            String currentPassword,
            String newPassword) {
        if (!validPassword(newPassword)) throw new IllegalArgumentException("New password is invalid");
        IdentityUser user = users.findByEmail(authenticatedEmail)
                .orElseThrow(() -> new BadCredentialsException("Authentication required"));
        ApplicationAccount account = accounts.findById(applicationAccountId)
                .filter(candidate -> candidate.getIdentityUserId().equals(user.getId()))
                .filter(candidate -> candidate.getStatus() == ApplicationAccountStatus.ACTIVE)
                .orElseThrow(() -> new BadCredentialsException("Application account is unavailable"));
        ApplicationPasswordCredential current = credentials.findByApplicationAccountId(account.getId())
                .orElseThrow(() -> new BadCredentialsException("Password is not configured"));
        if (!passwordEncoder.matches(currentPassword, current.getPasswordHash())) {
            throw new BadCredentialsException("Current password is incorrect");
        }
        replaceCredential(account, passwordEncoder.encode(newPassword), Instant.now(clock));
        audit.recordSystem(AuditEventType.PASSWORD_CHANGED, AuditOutcome.SUCCESS,
                user.getId(), account.getId(), account.getApplicationId(), "password-changed");
    }

    /**
     * Authenticates a password for one application and persists failed-attempt lockout state.
     *
     * @param email global identity email
     * @param applicationCode requested application
     * @param rawPassword password presented by the user
     * @param sourceIp request source address used by the rate limiter
     * @return the active application account after successful authentication
     * @throws BadCredentialsException for invalid credentials, lockout, or rate-limit rejection
     */
    @Transactional(noRollbackFor = BadCredentialsException.class)
    public ApplicationAccount authenticate(String email, String applicationCode, String rawPassword, String sourceIp) {
        IdentityUser user = users.findByEmail(email).orElse(null);
        Application application = applications.findByCode(applicationCode).orElse(null);
        if (user == null || application == null || user.getStatus() != EntityStatus.ACTIVE
                || application.getStatus() != EntityStatus.ACTIVE) {
            throw new BadCredentialsException("Invalid credentials");
        }
        ApplicationAccount account = accounts.findByIdentityUserIdAndApplicationId(user.getId(), application.getId())
                .orElseThrow(() -> new BadCredentialsException("Invalid credentials"));
        if (account.getStatus() != ApplicationAccountStatus.ACTIVE) {
            throw new BadCredentialsException("Invalid credentials");
        }
        Instant now = Instant.now(clock);
        if (account.isTemporarilyLocked(now)) {
            audit.recordSystem(AuditEventType.LOGIN_FAILURE, AuditOutcome.DENIED,
                    user.getId(), account.getId(), application.getId(), "temporary-account-lock");
            throw new BadCredentialsException("Invalid credentials");
        }
        if (!rateLimiter.allow(account.getId(), sourceIp == null ? "unknown" : sourceIp)) {
            throw new BadCredentialsException("Too many authentication attempts");
        }

        ApplicationPasswordCredential credential = credentials.findByApplicationAccountId(account.getId()).orElse(null);
        boolean valid = credential != null && passwordEncoder.matches(rawPassword, credential.getPasswordHash());
        if (!valid) {
            int failedAttempts = account.getFailedLoginAttempts() + 1;
            Duration lockDuration = progressiveLockDuration(failedAttempts);
            Instant lockUntil = failedAttempts >= lockThreshold ? now.plus(lockDuration) : null;
            account.recordFailedLogin(now, lockUntil);
            accounts.save(account);
            audit.recordSystem(AuditEventType.LOGIN_FAILURE,
                    lockUntil == null ? AuditOutcome.FAILURE : AuditOutcome.DENIED,
                    user.getId(), account.getId(), application.getId(),
                    lockUntil == null ? "invalid-password" : "temporary-lockout");
            if (lockUntil != null) {
                audit.recordSystem(AuditEventType.ACCOUNT_LOCKED, AuditOutcome.SUCCESS,
                        user.getId(), account.getId(), application.getId(), "temporary-account-lockout");
            }
            throw new BadCredentialsException("Invalid credentials");
        }

        account.resetFailedLogins();
        accounts.save(account);
        audit.recordSystem(AuditEventType.LOGIN_SUCCESS, AuditOutcome.SUCCESS,
                user.getId(), account.getId(), application.getId(), "password-authentication-success");
        return account;
    }

    private void replaceCredential(ApplicationAccount account, String encodedPassword, Instant now) {
        ApplicationPasswordCredential current=credentials.findByApplicationAccountId(account.getId()).orElse(null);
        if(current==null) {
            credentials.save(new ApplicationPasswordCredential(account.getId(),encodedPassword,now));
        } else {
            current.changePassword(encodedPassword,now);
            credentials.save(current);
        }
    }

    private Duration progressiveLockDuration(int failedAttempts) {
        int exponent = Math.min(4, Math.max(0, failedAttempts - lockThreshold));
        Duration requested = baseLockDuration.multipliedBy(1L << exponent);
        Duration maximum = Duration.ofMinutes(15);
        return requested.compareTo(maximum) > 0 ? maximum : requested;
    }

    private boolean validPassword(String password) {
        return password != null && password.length() >= 12 && password.length() <= 128;
    }
}
