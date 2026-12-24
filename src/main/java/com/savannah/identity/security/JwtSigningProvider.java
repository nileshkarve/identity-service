package com.savannah.identity.security;

import java.security.interfaces.RSAPublicKey;

public interface JwtSigningProvider {
    String keyId();
    RSAPublicKey publicKey();
    byte[] sign(byte[] signingInput);
}
