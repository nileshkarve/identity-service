package com.savannah.identity.service.impl;
import com.savannah.identity.config.IdentityProperties;
import com.savannah.identity.service.*;
import com.savannah.identity.entity.ChallengeStatus;

import com.savannah.identity.util.ValidationUtils;
import com.savannah.identity.constant.IdentityConstants;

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
public class ApplicationPasswordServiceImpl implements ApplicationPasswordService {
    private final ChallengeService challengeService;
    private final AccountAccessService access;
    private final IdentityEmailService mail;
    private final PasswordEncoder passwordEncoder;
    private final SecurityAuditService audit;
    private final PasswordAuthenticationService authenticator;
    private final Duration resetTtl;
    public ApplicationPasswordServiceImpl(PasswordAuthenticationService authenticator, IdentityEmailService mail, PasswordEncoder passwordEncoder, SecurityAuditService audit, IdentityProperties properties, AccountAccessService access, ChallengeService challengeService) {
        this.access = access;
        this.challengeService = challengeService;
        this.authenticator = authenticator;
        this.mail = mail;
        this.passwordEncoder = passwordEncoder;
        this.audit = audit;
        
        this.resetTtl = properties.password().resetTtl();
        
        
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
        ResetTarget target = eligibleTarget(email, applicationCode);
        if (target == null) return;
        issueResetChallenge(target);
    }

    private ResetTarget eligibleTarget(String email, String applicationCode) {
        if (email == null || email.isBlank() || !email.equals(email.trim())
                || applicationCode == null || applicationCode.isBlank()) return null;
        IdentityUser user = access.findUserByEmail(email).orElse(null);
        Application application = access.findApplicationByCode(applicationCode).orElse(null);
        if (user == null || application == null || user.getStatus() != EntityStatus.ACTIVE
                || application.getStatus() != EntityStatus.ACTIVE) return null;
        ApplicationAccount account = access.findAccount(user.getId(), application.getId())
                .orElse(null);
        return account == null || account.getStatus() != ApplicationAccountStatus.ACTIVE
                ? null : new ResetTarget(user, application, account);
    }

    private void issueResetChallenge(ResetTarget target) {
        IdentityUser user = target.user();
        Application application = target.application();
        ApplicationAccount account = target.account();
        Instant now = Instant.now(challengeService.clock());
        revokeResetChallenges(user, account, now);
        String rawToken = challengeService.tokens().createToken();
        IdentityChallenge challenge = new IdentityChallenge(
                user.getId(), account.getId(), ChallengePurpose.PASSWORD_RESET,
                user.getEmail(), challengeService.tokens().hash(rawToken), now.plus(resetTtl));
        challengeService.repository().save(challenge);
        mail.sendPasswordReset(user.getEmail(), rawToken, application.getPasswordResetUrl());
        audit.recordSystem(AuditEventType.PASSWORD_RESET_REQUESTED, AuditOutcome.SUCCESS,
                user.getId(), account.getId(), application.getId(), "password-reset-requested");
    }

    private void revokeResetChallenges(IdentityUser user, ApplicationAccount account, Instant now) {
        challengeService.revokeActive(user.getId(), account.getId(), ChallengePurpose.PASSWORD_RESET, now);
    }

    private record ResetTarget(IdentityUser user, Application application, ApplicationAccount account) { }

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
        Instant now = Instant.now(challengeService.clock());
        IdentityChallenge challenge = resetChallenge(rawToken, now);
        if (challenge == null) return false;
        if (!validPassword(newPassword)) { challenge.recordFailedAttempt(now); return false; }
        ApplicationAccount account = access.accounts().findById(challenge.getApplicationAccountId()).orElse(null);
        IdentityUser user = access.users().findById(challenge.getIdentityUserId()).orElse(null);
        if (account == null || user == null || account.getStatus() != ApplicationAccountStatus.ACTIVE
                || user.getStatus() != EntityStatus.ACTIVE) return false;
        finishReset(challenge, account, user, newPassword, now);
        return true;
    }

    private IdentityChallenge resetChallenge(String rawToken, Instant now) {
        IdentityChallenge challenge = challengeService.repository().findByTokenHashForUpdate(challengeService.tokens().hash(rawToken)).orElse(null);
        if (challenge == null || challenge.getPurpose() != ChallengePurpose.PASSWORD_RESET) return null;
        challenge.expireIfNeeded(now);
        return challenge.isRedeemable(now) ? challenge : null;
    }

    private void finishReset(IdentityChallenge challenge, ApplicationAccount account, IdentityUser user,
            String newPassword, Instant now) {
        replaceCredential(account, passwordEncoder.encode(newPassword), now);
        challenge.consume(now);
        access.authMethods().findByApplicationAccountIdAndMethodType(account.getId(), IdentityConstants.PASSWORD)
                .ifPresent(method -> {
                    method.activate();
                    access.authMethods().save(method);
                });
        account.resetFailedLogins();
        access.saveAccount(account);
        audit.recordSystem(AuditEventType.PASSWORD_RESET_COMPLETED, AuditOutcome.SUCCESS,
                user.getId(), account.getId(), account.getApplicationId(), "password-reset-completed");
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
        IdentityUser user = access.findUserByEmail(authenticatedEmail)
                .orElseThrow(() -> new BadCredentialsException("Authentication required"));
        ApplicationAccount account = access.accounts().findById(applicationAccountId)
                .filter(candidate -> candidate.getIdentityUserId().equals(user.getId()))
                .filter(candidate -> candidate.getStatus() == ApplicationAccountStatus.ACTIVE)
                .orElseThrow(() -> new BadCredentialsException("Application account is unavailable"));
        ApplicationPasswordCredential current = access.credentials().findByApplicationAccountId(account.getId())
                .orElseThrow(() -> new BadCredentialsException("Password is not configured"));
        if (!passwordEncoder.matches(currentPassword, current.getPasswordHash())) {
            throw new BadCredentialsException("Current password is incorrect");
        }
        replaceCredential(account, passwordEncoder.encode(newPassword), Instant.now(challengeService.clock()));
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

    public ApplicationAccount authenticate(String email, String applicationCode, String rawPassword, String sourceIp) {
        return authenticator.authenticate(email, applicationCode, rawPassword, sourceIp);
    }

    private void replaceCredential(ApplicationAccount account, String encodedPassword, Instant now) {
        ApplicationPasswordCredential current=access.credentials().findByApplicationAccountId(account.getId()).orElse(null);
        if(current==null) {
            access.credentials().save(new ApplicationPasswordCredential(account.getId(),encodedPassword,now));
        } else {
            current.changePassword(encodedPassword,now);
            access.credentials().save(current);
        }
    }



    private boolean validPassword(String password) {
        return ValidationUtils.isValidPasswordLength(password);
    }
}
