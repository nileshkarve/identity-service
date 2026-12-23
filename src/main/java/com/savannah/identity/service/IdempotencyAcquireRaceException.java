package com.savannah.identity.service;

public class IdempotencyAcquireRaceException extends RuntimeException {
    public IdempotencyAcquireRaceException(Throwable cause) {
        super("A concurrent request is acquiring this idempotency key", cause);
    }
}
