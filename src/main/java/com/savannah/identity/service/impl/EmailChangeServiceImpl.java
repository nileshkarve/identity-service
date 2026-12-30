package com.savannah.identity.service.impl;
import com.savannah.identity.config.IdentityProperties;
import com.savannah.identity.service.*;
import com.savannah.identity.util.ValidationUtils;

import com.savannah.identity.entity.AuditEventType;
import com.savannah.identity.entity.AuditOutcome;
import com.savannah.identity.entity.ChallengePurpose;
import com.savannah.identity.entity.ChallengeStatus;
import com.savannah.identity.entity.EntityStatus;
import com.savannah.identity.entity.IdentityChallenge;
import com.savannah.identity.entity.IdentityUser;
import com.savannah.identity.repository.IdentityChallengeRepository;
import com.savannah.identity.repository.IdentityUserRepository;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class EmailChangeServiceImpl implements EmailChangeService {
    private final ChallengeService challengeService;
    private final AccountAccessService access;
    private final IdentityEmailService email;
    private final SecurityAuditService audit;
    private final Duration ttl;

    public EmailChangeServiceImpl(IdentityEmailService email, SecurityAuditService audit, IdentityProperties properties, AccountAccessService access, ChallengeService challengeService) {
        this.access = access;
        this.challengeService = challengeService;
        this.email = email;
        this.audit = audit;
        this.ttl = properties.challenge().emailChangeTtl();
    }

    @Transactional
    public void request(String authenticatedEmail, String newEmail) {
        if (!ValidationUtils.isValidEmail(newEmail)) {
            throw new IllegalArgumentException("A valid new email address is required");
        }
        IdentityUser user = activeUser(authenticatedEmail);
        access.findUserByEmail(newEmail).filter(existing -> !existing.getId().equals(user.getId()))
                .ifPresent(existing -> { throw new IllegalStateException("Email address is already in use"); });
        if (user.getEmail().equalsIgnoreCase(newEmail)) {
            throw new IllegalArgumentException("New email address must differ from the current address");
        }

        issueChallenge(user, newEmail);
    }

    private void issueChallenge(IdentityUser user, String newEmail) {
        Instant now = Instant.now(challengeService.clock());
        challengeService.revokeActive(user.getId(), null, ChallengePurpose.EMAIL_CHANGE, now);
        String rawToken = challengeService.tokens().createToken();
        challengeService.repository().save(new IdentityChallenge(user.getId(), null, ChallengePurpose.EMAIL_CHANGE,
                newEmail, challengeService.tokens().hash(rawToken), now.plus(ttl)));
        email.sendEmailChange(newEmail, rawToken);
        audit.recordSystem(AuditEventType.EMAIL_CHANGE_REQUESTED, AuditOutcome.SUCCESS,
                user.getId(), null, null, "email-change-challenge-issued");
    }

    @Transactional
    public boolean complete(String authenticatedEmail, String rawToken) {
        IdentityUser user = activeUser(authenticatedEmail);
        IdentityChallenge challenge = challengeService.repository().findByTokenHashForUpdate(challengeService.tokens().hash(rawToken))
                .orElseThrow(() -> new IllegalArgumentException("Email-change challenge is invalid or expired"));
        Instant now = Instant.now(challengeService.clock());
        if (!validChallenge(challenge, user, now)) {
            rejectChallenge(user, challenge, now);
            return false;
        }
        String targetEmail = challenge.getTargetEmail();
        ensureTargetAvailable(targetEmail, user);
        user.changeEmail(targetEmail, now);
        challenge.consume(now);
        audit.recordSystem(AuditEventType.EMAIL_CHANGE_COMPLETED, AuditOutcome.SUCCESS,
                user.getId(), null, null, "email-change-confirmed");
        return true;
    }

    private boolean validChallenge(IdentityChallenge challenge, IdentityUser user, Instant now) {
        return challenge.getPurpose() == ChallengePurpose.EMAIL_CHANGE
                && challenge.getIdentityUserId().equals(user.getId()) && challenge.isRedeemable(now);
    }

    private IdentityUser activeUser(String emailAddress) {
        return access.findUserByEmail(emailAddress)
                .filter(value -> value.getStatus() == EntityStatus.ACTIVE)
                .orElseThrow(() -> new IllegalArgumentException("Authenticated identity was not found"));
    }

    private void ensureTargetAvailable(String targetEmail, IdentityUser user) {
        access.findUserByEmail(targetEmail).filter(existing -> !existing.getId().equals(user.getId()))
                .ifPresent(existing -> { throw new IllegalStateException("Email address is already in use"); });
    }

    private void rejectChallenge(IdentityUser user, IdentityChallenge challenge, Instant now) {
        challenge.recordFailedAttempt(now);
        challenge.expireIfNeeded(now);
        audit.recordSystem(AuditEventType.EMAIL_CHANGE_COMPLETED, AuditOutcome.FAILURE,
                user.getId(), null, null, "email-change-challenge-rejected");
    }
}
