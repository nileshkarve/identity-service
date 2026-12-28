package com.savannah.identity.service;

import java.nio.charset.StandardCharsets;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/** Computes a deterministic keyed fingerprint without retaining the submitted registration payload. */
@Component
public class RegistrationFingerprint {
    private final byte[] key;

    public RegistrationFingerprint(@Value("${identity.idempotency.hmac-key}") String key) {
        if (key == null || key.length() < 32) {
            throw new IllegalStateException("identity.idempotency.hmac-key must contain at least 32 characters");
        }
        this.key = key.getBytes(StandardCharsets.UTF_8);
    }

    public byte[] create(String email, String displayName, String mobileNumber, String authMethod) {
        try {
            Mac mac = Mac.getInstance(com.savannah.identity.IdentityConstants.HMAC_SHA_256);
            mac.init(new SecretKeySpec(key, com.savannah.identity.IdentityConstants.HMAC_SHA_256));
            String canonical = String.join("\u0000", email, displayName,
                    mobileNumber == null ? "" : mobileNumber, authMethod);
            return mac.doFinal(canonical.getBytes(StandardCharsets.UTF_8));
        } catch (java.security.GeneralSecurityException ex) {
            throw new IllegalStateException("HMAC-SHA-256 is unavailable", ex);
        }
    }
}
