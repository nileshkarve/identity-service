package com.savannah.identity.service;

public interface RegistrationFingerprint {
    public byte[] create(String email, String displayName, String mobileNumber, String authMethod);
}
