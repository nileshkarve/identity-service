package com.savannah.identity.security;

import java.security.interfaces.RSAPublicKey;

public record JwtVerificationKey(String keyId, RSAPublicKey publicKey) {}
