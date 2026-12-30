package com.savannah.identity.service;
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
public class AccountActivationService {
    private final IdentityChallengeRepository challenges;
    private final IdentityUserRepository users;
    private final ApplicationRepository applications;
    private final ApplicationAccountRepository accounts;
    private final ApplicationAccountAuthMethodRepository authMethods;
    private final ApplicationPasswordCredentialRepository credentials;
    private final ChallengeTokenService tokens;
     private final PasswordEncoder passwordEncoder;
    private final IdentityEmailService mail;
    private final SecurityAuditService audit;
     private final Clock clock;
     private final Duration tokenTtl;
    private final Duration resendCooldown;
    private final ApplicationUrlValidator applicationUrlValidator;
    public AccountActivationService(IdentityChallengeRepository challenges, IdentityUserRepository users,
                                    ApplicationRepository applications, ApplicationAccountRepository accounts,
                                    ApplicationAccountAuthMethodRepository authMethods, ApplicationPasswordCredentialRepository credentials,
                                    ChallengeTokenService tokens, PasswordEncoder passwordEncoder, IdentityEmailService mail,
                                    SecurityAuditService audit, Clock clock,
                                    @Value("${identity.activation.token-ttl:PT24H}") Duration tokenTtl,
                                    @Value("${identity.activation.resend-cooldown:PT1M}") Duration resendCooldown, ApplicationUrlValidator applicationUrlValidator) {
        this.challenges=challenges;
         this.users=users;
         this.applications=applications;
        this.accounts=accounts;
        this.authMethods=authMethods;
         this.credentials=credentials;
         this.tokens=tokens;
        this.passwordEncoder=passwordEncoder;
        this.mail=mail;
         this.audit=audit;
         this.clock=clock;
         this.tokenTtl=tokenTtl;
        this.resendCooldown=resendCooldown;
        this.applicationUrlValidator = applicationUrlValidator;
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
        return challenges.findByTokenHash(tokens.hash(rawToken)).filter(challenge ->
            challenge.getPurpose()==ChallengePurpose.ACCOUNT_ACTIVATION && challenge.isRedeemable(Instant.now(clock))).isPresent();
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
        if(rawToken==null || rawToken.isBlank() || newPassword==null || newPassword.length()<12 || newPassword.length()>128)
            throw new IllegalArgumentException("Activation token and a valid new password are required");
        Instant now=Instant.now(clock);
        IdentityChallenge challenge=challenges.findByTokenHashForUpdate(tokens.hash(rawToken))
            .orElseThrow(()->new IllegalArgumentException("Activation link is invalid or has expired"));
        if(challenge.getPurpose()!=ChallengePurpose.ACCOUNT_ACTIVATION || !challenge.isRedeemable(now))
            throw new IllegalArgumentException("Activation link is invalid or has expired");
        ApplicationAccount account=accounts.findById(challenge.getApplicationAccountId())
            .orElseThrow(()->new IllegalArgumentException("Activation account not found"));
        if(account.getStatus()!=ApplicationAccountStatus.PENDING_VERIFICATION)
            throw new IllegalArgumentException("Application account is not pending verification");
        IdentityUser user=users.findById(challenge.getIdentityUserId()).orElseThrow();
        if(user.getStatus()!=EntityStatus.ACTIVE) throw new IllegalArgumentException("Global identity is not active");
        challenge.consume(now);
         account.activate(now);
        user.verifyEmail(now);
        credentials.save(new ApplicationPasswordCredential(account.getId(),passwordEncoder.encode(newPassword),now));
        ApplicationAccountAuthMethod method=authMethods.findByApplicationAccountIdAndMethodType(account.getId(),com.savannah.identity.IdentityConstants.PASSWORD)
            .orElseGet(()->new ApplicationAccountAuthMethod(account.getId(),com.savannah.identity.IdentityConstants.PASSWORD,EntityStatus.ACTIVE));
        method.activate();
        authMethods.save(method);
        audit.recordSystem(AuditEventType.ACCOUNT_ACTIVATION,AuditOutcome.SUCCESS,user.getId(),account.getId(),
            account.getApplicationId(),"activation-link-redeemed");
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
        Instant now=Instant.now(clock);
        IdentityUser user=users.findByEmail(email).orElse(null);
        Application app=applications.findByCode(applicationCode).orElse(null);
        if(user==null || app==null) return;
        ApplicationAccount account=accounts.findByIdentityUserIdAndApplicationId(user.getId(),app.getId()).orElse(null);
        if(account==null || account.getStatus()!=ApplicationAccountStatus.PENDING_VERIFICATION) return;
        Instant since=now.minus(resendCooldown);
        List<IdentityChallenge> recent=challenges.findByIdentityUserIdAndApplicationAccountIdAndPurposeAndStatusAndCreatedAtAfter(
            user.getId(),account.getId(),ChallengePurpose.ACCOUNT_ACTIVATION,ChallengeStatus.ACTIVE,since);
        if(!recent.isEmpty()) return;
        challenges.findByIdentityUserIdAndApplicationAccountIdAndPurposeAndStatus(
            user.getId(),account.getId(),ChallengePurpose.ACCOUNT_ACTIVATION,ChallengeStatus.ACTIVE)
            .forEach(challenge->challenge.revoke(now));
        String token=tokens.createToken();
        challenges.save(new IdentityChallenge(user.getId(),account.getId(),ChallengePurpose.ACCOUNT_ACTIVATION,
            user.getEmail(),tokens.hash(token),now.plus(tokenTtl)));
        applicationUrlValidator.validateApplicationEmailActivationUrl(app.getActivationUrl());
        mail.send(user.getEmail(),token,app.getActivationUrl());
        audit.recordSystem(AuditEventType.ACTIVATION_RESEND,AuditOutcome.SUCCESS,user.getId(),account.getId(),app.getId(),"activation-link-resent");
    }
}
