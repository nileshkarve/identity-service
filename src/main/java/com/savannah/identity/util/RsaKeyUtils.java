package com.savannah.identity.util;

import com.savannah.identity.constant.IdentityConstants;
import java.security.KeyFactory;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

public final class RsaKeyUtils {
    private RsaKeyUtils() { }

    public static byte[] decodePem(String pemContent, String blockType) {
        return Base64.getMimeDecoder().decode(pemContent
                .replace("-----BEGIN " + blockType + "-----", "")
                .replace("-----END " + blockType + "-----", ""));
    }

    public static RSAPublicKey parsePublicKeyFromPem(String pemContent) {
        try {
            RSAPublicKey key = (RSAPublicKey) KeyFactory.getInstance(IdentityConstants.RSA)
                    .generatePublic(new X509EncodedKeySpec(decodePem(pemContent, "PUBLIC KEY")));
            if (key.getModulus().bitLength() < IdentityConstants.MIN_RSA_KEY_BITS)
                throw new IllegalStateException("JWT RSA key must be at least 3072 bits");
            return key;
        } catch (Exception ex) { throw new IllegalStateException("Could not parse RSA public key", ex); }
    }

}
