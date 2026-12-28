package com.savannah.identity.service;

import com.savannah.identity.entity.*;
import com.savannah.identity.repository.*;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AccountLinkService {
    private final IdentityUserRepository users;
    private final ApplicationRepository applications;
    private final ApplicationAccountRepository accounts;
    private final IdentityChallengeRepository challenges;
    private final ExternalIdentityRepository externalIdentities;
    private final ChallengeTokenService tokens;
    private final IdentityEmailService email;
    private final SecurityAuditService audit;
    private final Clock clock;
    private final Duration ttl;

    public AccountLinkService(IdentityUserRepository users, ApplicationRepository applications,
            ApplicationAccountRepository accounts, IdentityChallengeRepository challenges,
            ExternalIdentityRepository externalIdentities, ChallengeTokenService tokens,
            IdentityEmailService email, SecurityAuditService audit, Clock clock,
            @Value("${identity.challenge.account-link-ttl:PT15M}") Duration ttl) {
        this.users=users;
         this.applications=applications;
         this.accounts=accounts;
        this.challenges=challenges;
        this.externalIdentities=externalIdentities;
         this.tokens=tokens;
         this.email=email;
        this.audit=audit;
        this.clock=clock;
        this.ttl=ttl;
    }

    @Transactional
    public void request(String authenticatedEmail, String applicationCode) {
        IdentityUser user=users.findByEmail(authenticatedEmail).orElseThrow(()->new IllegalArgumentException("Authenticated user not found"));
        Application app=applications.findByCode(applicationCode).filter(a->a.getStatus()==EntityStatus.ACTIVE)
                .orElseThrow(()->new IllegalArgumentException("Application not found"));
        ApplicationAccount account=accounts.findByIdentityUserIdAndApplicationId(user.getId(),app.getId())
                .filter(a->a.getStatus()==ApplicationAccountStatus.ACTIVE)
                .orElseThrow(()->new IllegalStateException("Active application account required"));
        Instant now=Instant.now(clock);
        challenges.findByIdentityUserIdAndApplicationAccountIdAndPurposeAndStatus(
                user.getId(),account.getId(),ChallengePurpose.ACCOUNT_LINK,ChallengeStatus.ACTIVE)
                .forEach(existing->existing.revoke(now));
        String raw=tokens.createToken();
        challenges.save(new IdentityChallenge(user.getId(),account.getId(),ChallengePurpose.ACCOUNT_LINK,
                user.getEmail(),tokens.hash(raw),now.plus(ttl)));
        email.sendAccountLink(user.getEmail(),raw);
        audit.recordSystem(AuditEventType.ACCOUNT_LINK,AuditOutcome.SUCCESS,user.getId(),account.getId(),app.getId(),"account-link-challenge-issued");
    }

    @Transactional
    public boolean complete(String authenticatedEmail, String token, String issuer, String subject,
            String providerEmail, boolean emailVerified) {
        IdentityUser user=users.findByEmail(authenticatedEmail).orElseThrow(()->new IllegalArgumentException("Authenticated user not found"));
        IdentityChallenge challenge=challenges.findByTokenHashForUpdate(tokens.hash(token)).orElseThrow(()->new IllegalArgumentException("Link challenge is invalid or expired"));
        Instant now=Instant.now(clock);
        if(challenge.getPurpose()!=ChallengePurpose.ACCOUNT_LINK || !challenge.isRedeemable(now)
                || !challenge.getIdentityUserId().equals(user.getId()) || !emailVerified
                || providerEmail==null || !providerEmail.equalsIgnoreCase(user.getEmail())) {
            challenge.recordFailedAttempt(now);
            return false;
        }
        ExternalIdentity existing=externalIdentities.findByIssuerAndSubject(issuer,subject).orElse(null);
        if(existing!=null) {
            if(!existing.getIdentityUserId().equals(user.getId()))
                throw new IllegalStateException("External subject is already linked to a different identity");
            if(existing.getStatus()==EntityStatus.DISABLED) existing.relink(user.getId(),now);
            else throw new IllegalStateException("External identity is already linked");
        } else {
            externalIdentities.save(new ExternalIdentity(user.getId(),issuer,subject,providerEmail,true,now));
        }
        challenge.consume(now);
        audit.recordSystem(AuditEventType.ACCOUNT_LINK,AuditOutcome.SUCCESS,user.getId(),challenge.getApplicationAccountId(),null,"external-identity-linked");
        return true;
    }

    @Transactional
    public void unlink(String authenticatedEmail, String issuer, String subject) {
        IdentityUser user=users.findByEmail(authenticatedEmail).orElseThrow(()->new IllegalArgumentException("Authenticated user not found"));
        ExternalIdentity identity=externalIdentities.findByIssuerAndSubject(issuer,subject)
                .filter(value->value.getIdentityUserId().equals(user.getId()))
                .orElseThrow(()->new IllegalArgumentException("External identity not found"));
        identity.unlink(Instant.now(clock));
        audit.recordSystem(AuditEventType.ACCOUNT_LINK,AuditOutcome.SUCCESS,user.getId(),null,null,"external-identity-unlinked");
    }
}
