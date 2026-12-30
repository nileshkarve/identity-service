package com.savannah.identity.service.impl;
import com.savannah.identity.config.IdentityProperties;
import com.savannah.identity.service.*;
import com.savannah.identity.util.CryptoUtils;

import java.nio.charset.StandardCharsets;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/** Computes a deterministic keyed fingerprint without retaining the submitted registration payload. */
@Component
public class RegistrationFingerprintImpl implements RegistrationFingerprint {
    private final byte[] key;

    public RegistrationFingerprintImpl(IdentityProperties properties) {
        if (properties.idempotency().hmacKey().length() < 32) {
            throw new IllegalStateException("identity.idempotency.hmac-key must contain at least 32 characters");
        }
        this.key = properties.idempotency().hmacKey().getBytes(StandardCharsets.UTF_8);
    }

    public byte[] create(String email, String displayName, String mobileNumber, String authMethod) {
        String canonical = String.join("\u0000", email, displayName,
                mobileNumber == null ? "" : mobileNumber, authMethod);
        return CryptoUtils.hmacSha256(key, canonical.getBytes(StandardCharsets.UTF_8));
    }
}
