package com.savannah.identity.service.impl;
import com.savannah.identity.repository.ApplicationAuthenticationSessionRepository;
import com.savannah.identity.config.IdentityProperties;
import com.savannah.identity.service.AccountAccessService;
import com.savannah.identity.service.AccountLinkService;
import com.savannah.identity.service.ChallengeService;
import com.savannah.identity.service.IdentityEmailService;
import com.savannah.identity.service.SecurityAuditService;

import com.savannah.identity.entity.Application;
import com.savannah.identity.entity.ApplicationAccount;
import com.savannah.identity.entity.ApplicationAccountStatus;
import com.savannah.identity.entity.AuditEventType;
import com.savannah.identity.entity.AuditOutcome;
import com.savannah.identity.entity.ChallengePurpose;
import com.savannah.identity.entity.EntityStatus;
import com.savannah.identity.entity.ExternalIdentity;
import com.savannah.identity.entity.IdentityChallenge;
import com.savannah.identity.entity.IdentityUser;
import com.savannah.identity.repository.ExternalIdentityRepository;
import java.time.Duration;
import java.time.Instant;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AccountLinkServiceImpl implements AccountLinkService {
    private final ApplicationAuthenticationSessionRepository sessions;
    private final ChallengeService challengeService;
    private final AccountAccessService access;
    private final ExternalIdentityRepository externalIdentities;
    private final IdentityEmailService email;
    private final SecurityAuditService audit;
    private final Duration ttl;

    public AccountLinkServiceImpl(ExternalIdentityRepository externalIdentities, IdentityEmailService email, SecurityAuditService audit, IdentityProperties properties, AccountAccessService access, ChallengeService challengeService,
            ApplicationAuthenticationSessionRepository sessions) {
        this.sessions = sessions;
        this.access = access;
        this.challengeService = challengeService;
        this.externalIdentities=externalIdentities;
         this.email=email;
        this.audit=audit;
        this.ttl = properties.challenge().accountLinkTtl();
    }

    @Transactional
    public void request(String authenticatedEmail, String applicationCode) {
        IdentityUser user=access.findUserByEmail(authenticatedEmail).orElseThrow(()->new IllegalArgumentException("Authenticated user not found"));
        Application app=access.findApplicationByCode(applicationCode).filter(a->a.getStatus()==EntityStatus.ACTIVE)
                .orElseThrow(()->new IllegalArgumentException("Application not found"));
        ApplicationAccount account=access.findAccount(user.getId(),app.getId())
                .filter(a->a.getStatus()==ApplicationAccountStatus.ACTIVE)
                .orElseThrow(()->new IllegalStateException("Active application account required"));
        Instant now=Instant.now(challengeService.clock());
        challengeService.revokeActive(user.getId(), account.getId(), ChallengePurpose.ACCOUNT_LINK, now);
        String raw=challengeService.tokens().createToken();
        challengeService.repository().save(new IdentityChallenge(user.getId(),account.getId(),ChallengePurpose.ACCOUNT_LINK,
                user.getEmail(),challengeService.tokens().hash(raw),now.plus(ttl)));
        email.sendAccountLink(user.getEmail(),raw);
        audit.recordSystem(AuditEventType.ACCOUNT_LINK,AuditOutcome.SUCCESS,user.getId(),account.getId(),app.getId(),"account-link-challenge-issued");
    }

    @Transactional
    public boolean complete(String authenticatedEmail, String token, String issuer, String subject,
            String providerEmail, boolean emailVerified) {
        IdentityUser user=access.findUserByEmail(authenticatedEmail).orElseThrow(()->new IllegalArgumentException("Authenticated user not found"));
        IdentityChallenge challenge=challengeService.repository().findByTokenHashForUpdate(challengeService.tokens().hash(token)).orElseThrow(()->new IllegalArgumentException("Link challenge is invalid or expired"));
        Instant now=Instant.now(challengeService.clock());
        if(challenge.getPurpose()!=ChallengePurpose.ACCOUNT_LINK || !challenge.isRedeemable(now)
                || !challenge.getIdentityUserId().equals(user.getId()) || !emailVerified
                || providerEmail==null || !providerEmail.equalsIgnoreCase(user.getEmail())) {
            challenge.recordFailedAttempt(now);
            return false;
        }
        linkExternal(user, issuer, subject, providerEmail, now);
        challenge.consume(now);
        audit.recordSystem(AuditEventType.ACCOUNT_LINK,AuditOutcome.SUCCESS,user.getId(),challenge.getApplicationAccountId(),null,"external-identity-linked");
        return true;
    }

    private void linkExternal(IdentityUser user, String issuer, String subject, String providerEmail, Instant now) {
        ExternalIdentity existing=externalIdentities.findByIssuerAndSubject(issuer,subject).orElse(null);
        if(existing!=null) {
            if(!existing.getIdentityUserId().equals(user.getId()))
                throw new IllegalStateException("External subject is already linked to a different identity");
            if(existing.getStatus()==EntityStatus.DISABLED) existing.relink(user.getId(),now);
            else throw new IllegalStateException("External identity is already linked");
        } else {
            externalIdentities.save(new ExternalIdentity(user.getId(),issuer,subject,providerEmail,true,now));
        }
    }

    @Transactional
    public void unlink(String authenticatedEmail, String issuer, String subject) {
        IdentityUser user=access.findUserByEmail(authenticatedEmail).orElseThrow(()->new IllegalArgumentException("Authenticated user not found"));
        ExternalIdentity identity=externalIdentities.findByIssuerAndSubject(issuer,subject)
                .filter(value->value.getIdentityUserId().equals(user.getId()))
                .orElseThrow(()->new IllegalArgumentException("External identity not found"));
        Instant now = challengeService.clock().instant();
        identity.unlink(now);
        sessions.revokeForIdentity(user.getId(), "GOOGLE_OIDC", now);
        audit.recordSystem(AuditEventType.ACCOUNT_LINK,AuditOutcome.SUCCESS,user.getId(),null,null,"external-identity-unlinked");
    }
}
