package com.savannah.identity.security;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.PSSParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import org.springframework.context.annotation.Profile;
import org.springframework.core.env.Environment;
import org.springframework.stereotype.Component;

@Component
@Profile("local")
public class PemFileJwtSigningProvider implements JwtSigningProvider {
    private final RSAPrivateKey privateKey;
    private final RSAPublicKey publicKey;
    private final String kid;
    private final List<JwtVerificationKey> verificationKeys;

    public PemFileJwtSigningProvider(Environment env) {
        try {
            String privatePath = env.getProperty("identity.jwt.local.private-key-path");
            String publicPath = env.getProperty("identity.jwt.local.public-key-path");
            if (privatePath == null || publicPath == null) {
                throw new IllegalStateException("JWT PEM key paths must be configured");
            }
            KeyFactory factory = KeyFactory.getInstance("RSA");
            this.privateKey = (RSAPrivateKey) factory.generatePrivate(
                    new PKCS8EncodedKeySpec(readPem(Path.of(privatePath), "PRIVATE KEY")));
            this.publicKey = readPublicKey(factory, Path.of(publicPath));
            if (publicKey.getModulus().bitLength() < 3072
                    || !publicKey.getModulus().equals(privateKey.getModulus())) {
                throw new IllegalStateException("JWT RSA key must be at least 3072 bits and the PEM pair must match");
            }
            this.kid = keyId(publicKey);
            List<JwtVerificationKey> keys = new ArrayList<>();
            keys.add(new JwtVerificationKey(kid, publicKey));
            String previousPaths = env.getProperty("identity.jwt.local.previous-public-key-paths", "");
            for (String previousPath : previousPaths.split(",")) {
                if (!previousPath.isBlank()) {
                    RSAPublicKey previousKey = readPublicKey(factory, Path.of(previousPath.trim()));
                    if (previousKey.getModulus().bitLength() < 3072) {
                        throw new IllegalStateException("Previous JWT RSA key must be at least 3072 bits");
                    }
                    keys.add(new JwtVerificationKey(keyId(previousKey), previousKey));
                }
            }
            ensureUniqueKeyIds(keys);
            this.verificationKeys = List.copyOf(keys);
        } catch (Exception ex) {
            throw new IllegalStateException("Could not load or validate configured RSA PEM keys", ex);
        }
    }

    private static RSAPublicKey readPublicKey(KeyFactory factory, Path file) throws Exception {
        return (RSAPublicKey) factory.generatePublic(
                new X509EncodedKeySpec(readPem(file, "PUBLIC KEY")));
    }

    private static byte[] readPem(Path file, String type) throws Exception {
        String pem = Files.readString(file);
        return Base64.getMimeDecoder().decode(pem
                .replace("-----BEGIN " + type + "-----", "")
                .replace("-----END " + type + "-----", ""));
    }

    private static String keyId(RSAPublicKey key) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance(com.savannah.identity.IdentityConstants.SHA_256).digest(key.getEncoded()), 0, 12);
    }

    private static void ensureUniqueKeyIds(List<JwtVerificationKey> keys) {
        long distinct = keys.stream().map(JwtVerificationKey::keyId).distinct().count();
        if (distinct != keys.size()) throw new IllegalStateException("JWT verification key IDs must be unique");
    }

    @Override public String keyId() { return kid;
    }
    @Override public RSAPublicKey publicKey() { return publicKey;
    }
    @Override public List<JwtVerificationKey> verificationKeys() { return verificationKeys;
    }

    @Override
    public byte[] sign(byte[] signingInput) {
        try {
            Signature signature = Signature.getInstance("RSASSA-PSS");
            signature.setParameter(new PSSParameterSpec(com.savannah.identity.IdentityConstants.SHA_256, "MGF1", MGF1ParameterSpec.SHA256, 32, 1));
            signature.initSign(privateKey);
            signature.update(signingInput);
            return signature.sign();
        } catch (Exception ex) {
            throw new IllegalStateException("PS256 signing failed", ex);
        }
    }
}
