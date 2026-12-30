package com.savannah.identity.service;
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

public interface AccountLoginRateLimiter {
    public boolean allow(UUID accountId, String sourceIp);
}
