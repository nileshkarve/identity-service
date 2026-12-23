package com.savannah.identity.service;

import com.savannah.identity.domain.AuditEventType;
import com.savannah.identity.domain.AuditOutcome;
import com.savannah.identity.domain.ChallengePurpose;
import com.savannah.identity.domain.ChallengeStatus;
import com.savannah.identity.domain.EntityStatus;
import com.savannah.identity.domain.IdentityChallenge;
import com.savannah.identity.domain.IdentityUser;
import com.savannah.identity.repository.IdentityChallengeRepository;
import com.savannah.identity.repository.IdentityUserRepository;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class EmailChangeService {
    private final IdentityUserRepository users;
    private final IdentityChallengeRepository challenges;
    private final ChallengeTokenService tokens;
    private final ActivationEmailService email;
    private final SecurityAuditService audit;
    private final Clock clock;
    private final Duration ttl;

    public EmailChangeService(IdentityUserRepository users, IdentityChallengeRepository challenges,
            ChallengeTokenService tokens, ActivationEmailService email, SecurityAuditService audit, Clock clock,
            @Value("${identity.challenge.email-change-ttl:PT30M}") Duration ttl) {
        this.users = users;
        this.challenges = challenges;
        this.tokens = tokens;
        this.email = email;
        this.audit = audit;
        this.clock = clock;
        this.ttl = ttl;
    }

    @Transactional
    public void request(String authenticatedEmail, String newEmail) {
        if (newEmail == null || newEmail.isBlank() || !newEmail.equals(newEmail.trim())
                || !newEmail.matches("^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$")) {
            throw new IllegalArgumentException("A valid new email address is required");
        }
        IdentityUser user = users.findByEmailIgnoreCase(authenticatedEmail)
                .filter(value -> value.getStatus() == EntityStatus.ACTIVE)
                .orElseThrow(() -> new IllegalArgumentException("Authenticated identity was not found"));
        users.findByEmailIgnoreCase(newEmail).filter(existing -> !existing.getId().equals(user.getId()))
                .ifPresent(existing -> { throw new IllegalStateException("Email address is already in use"); });
        if (user.getEmail().equalsIgnoreCase(newEmail)) {
            throw new IllegalArgumentException("New email address must differ from the current address");
        }

        Instant now = Instant.now(clock);
        challenges.findByIdentityUserIdAndApplicationAccountIdAndPurposeAndStatus(
                user.getId(), null, ChallengePurpose.EMAIL_CHANGE, ChallengeStatus.ACTIVE)
                .forEach(existing -> existing.revoke(now));
        String rawToken = tokens.createToken();
        challenges.save(new IdentityChallenge(user.getId(), null, ChallengePurpose.EMAIL_CHANGE,
                newEmail, tokens.hash(rawToken), now.plus(ttl)));
        email.sendEmailChange(newEmail, rawToken);
        audit.recordSystem(AuditEventType.EMAIL_CHANGE_REQUESTED, AuditOutcome.SUCCESS,
                user.getId(), null, null, "email-change-challenge-issued");
    }

    @Transactional
    public boolean complete(String authenticatedEmail, String rawToken) {
        IdentityUser user = users.findByEmailIgnoreCase(authenticatedEmail)
                .filter(value -> value.getStatus() == EntityStatus.ACTIVE)
                .orElseThrow(() -> new IllegalArgumentException("Authenticated identity was not found"));
        IdentityChallenge challenge = challenges.findByTokenHashForUpdate(tokens.hash(rawToken))
                .orElseThrow(() -> new IllegalArgumentException("Email-change challenge is invalid or expired"));
        Instant now = Instant.now(clock);
        if (challenge.getPurpose() != ChallengePurpose.EMAIL_CHANGE
                || !challenge.getIdentityUserId().equals(user.getId()) || !challenge.isRedeemable(now)) {
            challenge.recordFailedAttempt(now);
            challenge.expireIfNeeded(now);
            audit.recordSystem(AuditEventType.EMAIL_CHANGE_COMPLETED, AuditOutcome.FAILURE,
                    user.getId(), null, null, "email-change-challenge-rejected");
            return false;
        }
        String targetEmail = challenge.getTargetEmail();
        users.findByEmailIgnoreCase(targetEmail).filter(existing -> !existing.getId().equals(user.getId()))
                .ifPresent(existing -> { throw new IllegalStateException("Email address is already in use"); });
        user.changeEmail(targetEmail, now);
        challenge.consume(now);
        audit.recordSystem(AuditEventType.EMAIL_CHANGE_COMPLETED, AuditOutcome.SUCCESS,
                user.getId(), null, null, "email-change-confirmed");
        return true;
    }
}
