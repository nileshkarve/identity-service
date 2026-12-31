package com.savannah.identity.service;
import java.util.UUID;

public interface AccountLoginRateLimiter {
    public boolean allow(UUID accountId, String sourceIp);
}
