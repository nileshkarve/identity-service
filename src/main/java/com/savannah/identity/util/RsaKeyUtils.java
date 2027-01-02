package com.savannah.identity.util;

import com.savannah.identity.constant.IdentityConstants;
import java.security.KeyFactory;
import java.security.Signature;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.PSSParameterSpec;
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

    public static RSAPrivateKey parsePrivateKeyFromPem(String pemContent) {
        try {
            return (RSAPrivateKey) KeyFactory.getInstance(IdentityConstants.RSA)
                    .generatePrivate(new PKCS8EncodedKeySpec(decodePem(pemContent, "PRIVATE KEY")));
        } catch (Exception ex) { throw new IllegalStateException("Could not parse RSA private key", ex); }
    }

    public static byte[] signPs256(RSAPrivateKey privateKey, byte[] signingInput) {
        try {
            Signature signature = Signature.getInstance(IdentityConstants.RSASSA_PSS);
            signature.setParameter(new PSSParameterSpec(IdentityConstants.SHA_256, IdentityConstants.MGF1, MGF1ParameterSpec.SHA256, 32, 1));
            signature.initSign(privateKey);
            signature.update(signingInput);
            return signature.sign();
        } catch (Exception ex) { throw new IllegalStateException("PS256 signing failed", ex); }
    }
}
