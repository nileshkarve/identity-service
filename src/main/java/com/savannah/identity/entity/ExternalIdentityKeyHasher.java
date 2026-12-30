package com.savannah.identity.entity;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * Produces the compact database key for an exact OIDC issuer and subject pair.
 *
 * <p>The values are encoded with explicit byte lengths so different pairs cannot
 * become the same input through concatenation ambiguity. No case folding,
 * trimming, or other normalization is applied.</p>
 */
public final class ExternalIdentityKeyHasher {

    private static final byte[] DOMAIN_SEPARATOR =
            "savannah.external-identity-key.v1".getBytes(StandardCharsets.UTF_8);

    private ExternalIdentityKeyHasher() {
    }

    public static byte[] hash(String issuer, String subject) {
        if (issuer == null || issuer.isEmpty()) {
            throw new IllegalArgumentException("Issuer must not be null or empty");
        }
        if (subject == null || subject.isEmpty()) {
            throw new IllegalArgumentException("Subject must not be null or empty");
        }

        byte[] issuerBytes = issuer.getBytes(StandardCharsets.UTF_8);
        byte[] subjectBytes = subject.getBytes(StandardCharsets.UTF_8);

        ByteBuffer encoded = ByteBuffer.allocate(
                DOMAIN_SEPARATOR.length
                        + Integer.BYTES + issuerBytes.length
                        + Integer.BYTES + subjectBytes.length);
        encoded.put(DOMAIN_SEPARATOR);
        encoded.putInt(issuerBytes.length);
        encoded.put(issuerBytes);
        encoded.putInt(subjectBytes.length);
        encoded.put(subjectBytes);

        try {
            return MessageDigest.getInstance(com.savannah.identity.IdentityConstants.SHA_256).digest(encoded.array());
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 is not available in this Java runtime", exception);
        }
    }
}
