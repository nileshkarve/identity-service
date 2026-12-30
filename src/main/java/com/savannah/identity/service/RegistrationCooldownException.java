package com.savannah.identity.service;

public class RegistrationCooldownException extends RuntimeException {
    private final long retryAfter;
    public RegistrationCooldownException(long retryAfter) {
        super("Activation email was recently sent");
        this.retryAfter = retryAfter;
    }
    public long getRetryAfter() { return retryAfter; }
}
