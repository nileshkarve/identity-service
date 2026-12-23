package com.savannah.identity.service;

import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import org.springframework.stereotype.Component;

@Component
public class AccountLoginRateLimiter {

    private static final int MAX_ATTEMPTS_PER_WINDOW = 10;
    private static final Duration WINDOW = Duration.ofMinutes(1);
    private final ConcurrentHashMap<String, Window> attempts = new ConcurrentHashMap<>();

    public boolean allow(java.util.UUID accountId, String sourceIp) {
        String key = accountId + ":" + sourceIp;
        Instant now = Instant.now();
        Window window = attempts.compute(key, (ignored, existing) -> {
            if (existing == null || existing.startedAt.plus(WINDOW).isBefore(now)) {
                return new Window(now, new AtomicInteger(1));
            }
            existing.count.incrementAndGet();
            return existing;
        });
        return window.count.get() <= MAX_ATTEMPTS_PER_WINDOW;
    }

    private record Window(Instant startedAt, AtomicInteger count) {
    }
}
