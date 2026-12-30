package com.savannah.identity.service.impl;
import lombok.RequiredArgsConstructor;
import com.savannah.identity.service.*;
import com.savannah.identity.util.CryptoUtils;

import com.savannah.identity.entity.ApplicationLoginRateLimit;
import com.savannah.identity.repository.ApplicationLoginRateLimitRepository;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.annotation.Propagation;

@Component
@RequiredArgsConstructor
public class AccountLoginRateLimiterImpl implements AccountLoginRateLimiter {

    private static final int MAX_ATTEMPTS_PER_WINDOW = 10;
    private static final Duration WINDOW = Duration.ofMinutes(1);

    private final ApplicationLoginRateLimitRepository rateLimits;
    private final Clock clock;

    

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public boolean allow(UUID accountId, String sourceIp) {
        Instant now = Instant.now(clock);
        byte[] ipHash = hash(sourceIp == null ? "unknown" : sourceIp);
        ApplicationLoginRateLimit record = rateLimits.findForUpdate(accountId, ipHash).orElse(null);
        if (record == null) {
            record = new ApplicationLoginRateLimit(accountId, ipHash, now);
        } else {
            Instant newWindowStart = record.getWindowStartedAt().plus(WINDOW).isBefore(now) ? now : null;
            record.recordAttempt(now, newWindowStart);
        }
        rateLimits.save(record);
        return record.getAttemptCount() <= MAX_ATTEMPTS_PER_WINDOW;
    }

    private byte[] hash(String sourceIp) { return CryptoUtils.sha256(sourceIp); }
}
