package com.savannah.identity.service.impl;
import com.savannah.identity.config.IdentityProperties;
import com.savannah.identity.service.*;
import com.savannah.identity.util.ValidationUtils;
import com.savannah.identity.constant.IdentityConstants;
import com.savannah.identity.entity.*;
import com.savannah.identity.repository.*;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
@Service
public class AccountActivationServiceImpl implements AccountActivationService {
    private final ChallengeService challengeService;
    private final AccountAccessService access;
     private final PasswordEncoder passwordEncoder;
    private final IdentityEmailService mail;
    private final SecurityAuditService audit;
     private final Duration tokenTtl;
    private final Duration resendCooldown;
    public AccountActivationServiceImpl(PasswordEncoder passwordEncoder, IdentityEmailService mail, SecurityAuditService audit, IdentityProperties properties, AccountAccessService access, ChallengeService challengeService) {
        this.access = access;
        this.challengeService = challengeService;
        this.passwordEncoder=passwordEncoder;
        this.mail=mail;
         this.audit=audit;
         this.tokenTtl = properties.activation().tokenTtl();
        this.resendCooldown = properties.activation().resendCooldown();
    }
    /**
     * Reports whether a raw activation token belongs to a live activation challenge.
     * The token is hashed before lookup and is never persisted or logged in plaintext.
     *
     * @param rawToken one-time token received from the activation link
     * @return {@code true} only while the matching activation challenge is redeemable
     */
    @Transactional(readOnly=true)
    public boolean validate(String rawToken) {
        if(rawToken==null || rawToken.isBlank()) return false;
        return challengeService.repository().findByTokenHash(challengeService.tokens().hash(rawToken)).filter(challenge ->
            challenge.getPurpose()==ChallengePurpose.ACCOUNT_ACTIVATION && challenge.isRedeemable(Instant.now(challengeService.clock()))).isPresent();
    }
    /**
     * Redeems an activation challenge and activates only its bound application account.
     * Password creation, challenge consumption, auth-method activation, and audit writes
     * participate in the same transaction.
     *
     * @param rawToken one-time token received from the activation link
     * @param newPassword password selected by the account owner
     * @throws IllegalArgumentException when the token, password, identity, or account is invalid
     */
    @Transactional
    public void activate(String rawToken,String newPassword) {
        if(rawToken==null || rawToken.isBlank() || !ValidationUtils.isValidPasswordLength(newPassword))
            throw new IllegalArgumentException("Activation token and a valid new password are required");
        Instant now=Instant.now(challengeService.clock());
        IdentityChallenge challenge=redeemChallenge(rawToken, now);
        ApplicationAccount account=access.accounts().findById(challenge.getApplicationAccountId())
            .orElseThrow(()->new IllegalArgumentException("Activation account not found"));
        if(account.getStatus()!=ApplicationAccountStatus.PENDING_VERIFICATION)
            throw new IllegalArgumentException("Application account is not pending verification");
        IdentityUser user=access.users().findById(challenge.getIdentityUserId()).orElseThrow();
        if(user.getStatus()!=EntityStatus.ACTIVE) throw new IllegalArgumentException("Global identity is not active");
        finishActivation(challenge, account, user, newPassword, now);
    }

    private void finishActivation(IdentityChallenge challenge, ApplicationAccount account, IdentityUser user,
            String newPassword, Instant now) {
        challenge.consume(now);
        account.activate(now);
        user.verifyEmail(now);
        access.credentials().save(new ApplicationPasswordCredential(account.getId(),passwordEncoder.encode(newPassword),now));
        activatePasswordMethod(account);
        audit.recordSystem(AuditEventType.ACCOUNT_ACTIVATION,AuditOutcome.SUCCESS,user.getId(),account.getId(),
            account.getApplicationId(),"activation-link-redeemed");
    }

    private IdentityChallenge redeemChallenge(String rawToken, Instant now) {
        IdentityChallenge challenge=challengeService.repository().findByTokenHashForUpdate(challengeService.tokens().hash(rawToken))
            .orElseThrow(()->new IllegalArgumentException("Activation link is invalid or has expired"));
        if(challenge.getPurpose()!=ChallengePurpose.ACCOUNT_ACTIVATION || !challenge.isRedeemable(now))
            throw new IllegalArgumentException("Activation link is invalid or has expired");
        return challenge;
    }

    private void activatePasswordMethod(ApplicationAccount account) {
        ApplicationAccountAuthMethod method=access.authMethods().findByApplicationAccountIdAndMethodType(account.getId(),IdentityConstants.PASSWORD)
            .orElseGet(()->new ApplicationAccountAuthMethod(account.getId(),IdentityConstants.PASSWORD,EntityStatus.ACTIVE));
        method.activate();
        access.authMethods().save(method);
    }
    /**
     * Sends a fresh activation link when an eligible pending account is outside its resend cooldown.
     * Missing or ineligible accounts are deliberately ignored to avoid account enumeration.
     *
     * @param email address to look up without changing its supplied casing
     * @param applicationCode application that owns the pending account
     */
    @Transactional
    public void resend(String email,String applicationCode) {
        Instant now=Instant.now(challengeService.clock());
        IdentityUser user=access.findUserByEmail(email).orElse(null);
        Application app=access.findApplicationByCode(applicationCode).orElse(null);
        if(user==null || app==null) return;
        ApplicationAccount account=access.findAccount(user.getId(),app.getId()).orElse(null);
        if(account==null || account.getStatus()!=ApplicationAccountStatus.PENDING_VERIFICATION) return;
        resendForAccount(user, app, account, now);
    }

    private void resendForAccount(IdentityUser user, Application app, ApplicationAccount account, Instant now) {
        if(challengeService.withinResendCooldown(user.getId(), account.getId(), ChallengePurpose.ACCOUNT_ACTIVATION,
                now, resendCooldown)) return;
        challengeService.revokeActive(user.getId(), account.getId(), ChallengePurpose.ACCOUNT_ACTIVATION, now);
        String token=challengeService.tokens().createToken();
        challengeService.repository().save(new IdentityChallenge(user.getId(),account.getId(),ChallengePurpose.ACCOUNT_ACTIVATION,
            user.getEmail(),challengeService.tokens().hash(token),now.plus(tokenTtl)));
        mail.send(user.getEmail(),token,app.getActivationUrl());
        audit.recordSystem(AuditEventType.ACTIVATION_RESEND,AuditOutcome.SUCCESS,user.getId(),account.getId(),app.getId(),"activation-link-resent");
    }
}
