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
import lombok.RequiredArgsConstructor;

@Service
@RequiredArgsConstructor
public class PasswordAuthenticationServiceImpl implements PasswordAuthenticationService {
    private final AccountAccessService access;
    private final PasswordEncoder passwordEncoder;
    private final SecurityAuditService audit;
    private final AccountLoginRateLimiter rateLimiter;
    private final Clock clock;
    private final IdentityProperties properties;
    @Transactional(noRollbackFor = BadCredentialsException.class)
    public ApplicationAccount authenticate(String email, String applicationCode, String rawPassword, String sourceIp) {
        LoginContext login = resolveLogin(email, applicationCode);
        Instant now = Instant.now(clock);
        rejectLocked(login, now);
        if (!rateLimiter.allow(login.account().getId(), sourceIp == null ? "unknown" : sourceIp))
            throw new BadCredentialsException("Too many authentication attempts");
        ApplicationPasswordCredential credential = access.credentials().findByApplicationAccountId(login.account().getId()).orElse(null);
        if (credential == null || !passwordEncoder.matches(rawPassword, credential.getPasswordHash()))
            rejectInvalidPassword(login, now);
        login.account().resetFailedLogins();
        access.saveAccount(login.account());
        audit.recordSystem(AuditEventType.LOGIN_SUCCESS, AuditOutcome.SUCCESS,
                login.user().getId(), login.account().getId(), login.application().getId(), "password-authentication-success");
        return login.account();
    }

    private LoginContext resolveLogin(String email, String applicationCode) {
        IdentityUser user = access.findUserByEmail(email).orElse(null);
        Application application = access.findApplicationByCode(applicationCode).orElse(null);
        if (user == null || application == null || user.getStatus() != EntityStatus.ACTIVE
                || application.getStatus() != EntityStatus.ACTIVE)
            throw new BadCredentialsException("Invalid credentials");
        ApplicationAccount account = access.findAccount(user.getId(), application.getId())
                .orElseThrow(() -> new BadCredentialsException("Invalid credentials"));
        if (account.getStatus() != ApplicationAccountStatus.ACTIVE)
            throw new BadCredentialsException("Invalid credentials");
        return new LoginContext(user, application, account);
    }

    private void rejectLocked(LoginContext login, Instant now) {
        if (login.account().isTemporarilyLocked(now)) {
            audit.recordSystem(AuditEventType.LOGIN_FAILURE, AuditOutcome.DENIED,
                    login.user().getId(), login.account().getId(), login.application().getId(), "temporary-account-lock");
            throw new BadCredentialsException("Invalid credentials");
        }
    }

    private void rejectInvalidPassword(LoginContext login, Instant now) {
            int failedAttempts = login.account().getFailedLoginAttempts() + 1;
            Duration lockDuration = progressiveLockDuration(failedAttempts);
            Instant lockUntil = failedAttempts >= properties.password().lockThreshold() ? now.plus(lockDuration) : null;
            login.account().recordFailedLogin(now, lockUntil);
            access.saveAccount(login.account());
            audit.recordSystem(AuditEventType.LOGIN_FAILURE,
                    lockUntil == null ? AuditOutcome.FAILURE : AuditOutcome.DENIED,
                    login.user().getId(), login.account().getId(), login.application().getId(),
                    lockUntil == null ? "invalid-password" : "temporary-lockout");
            if (lockUntil != null) {
                audit.recordSystem(AuditEventType.ACCOUNT_LOCKED, AuditOutcome.SUCCESS,
                        login.user().getId(), login.account().getId(), login.application().getId(), "temporary-account-lockout");
            }
            throw new BadCredentialsException("Invalid credentials");
    }
    private record LoginContext(IdentityUser user, Application application, ApplicationAccount account) { }
    private Duration progressiveLockDuration(int failedAttempts) {
        int exponent = Math.min(4, Math.max(0, failedAttempts - properties.password().lockThreshold()));
        Duration requested = properties.password().baseLockDuration().multipliedBy(1L << exponent);
        Duration maximum = Duration.ofMinutes(15);
        return requested.compareTo(maximum) > 0 ? maximum : requested;
    }
}
