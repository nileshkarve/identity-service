package com.savannah.identity.service;

import com.savannah.identity.domain.ApplicationLoginRateLimit;
import com.savannah.identity.repository.ApplicationLoginRateLimitRepository;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

@Component
public class AccountLoginRateLimiter {

    private static final int MAX_ATTEMPTS_PER_WINDOW = 10;
    private static final Duration WINDOW = Duration.ofMinutes(1);

    private final ApplicationLoginRateLimitRepository rateLimits;

    public AccountLoginRateLimiter(ApplicationLoginRateLimitRepository rateLimits) {
        this.rateLimits = rateLimits;
    }

    @Transactional
    public boolean allow(UUID accountId, String sourceIp) {
        Instant now = Instant.now();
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

    private byte[] hash(String sourceIp) {
        try {
            return MessageDigest.getInstance("SHA-256")
                    .digest(sourceIp.getBytes(StandardCharsets.UTF_8));
        } catch (java.security.NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 is unavailable", exception);
        }
    }
}
