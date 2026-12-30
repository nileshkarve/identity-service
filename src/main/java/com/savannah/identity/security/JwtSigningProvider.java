package com.savannah.identity.security;

import java.security.interfaces.RSAPublicKey;
import java.util.List;

public interface JwtSigningProvider {
    String keyId();
    RSAPublicKey publicKey();
    byte[] sign(byte[] signingInput);

    default List<JwtVerificationKey> verificationKeys() {
        return List.of(new JwtVerificationKey(keyId(), publicKey()));
    }
}
