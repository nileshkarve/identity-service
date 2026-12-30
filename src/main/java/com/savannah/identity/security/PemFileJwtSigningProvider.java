package com.savannah.identity.security;
import com.savannah.identity.config.IdentityProperties;
import com.savannah.identity.util.CryptoUtils;
import com.savannah.identity.util.RsaKeyUtils;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.util.ArrayList;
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

    public PemFileJwtSigningProvider(IdentityProperties properties) {
        KeyMaterial material = load(properties);
        this.privateKey = material.privateKey();
        this.publicKey = material.publicKey();
        this.kid = material.kid();
        this.verificationKeys = material.verificationKeys();
    }

    private static KeyMaterial load(IdentityProperties properties) {
        try {
            String privatePath = properties.jwt().local().privateKeyPath();
            String publicPath = properties.jwt().local().publicKeyPath();
            if (privatePath == null || publicPath == null) {
                throw new IllegalStateException("JWT PEM key paths must be configured");
            }
            RSAPrivateKey privateKey = RsaKeyUtils.parsePrivateKeyFromPem(Files.readString(Path.of(privatePath)));
            RSAPublicKey publicKey = readPublicKey(Path.of(publicPath));
            validatePair(publicKey, privateKey);
            String kid = keyId(publicKey);
            List<JwtVerificationKey> keys = verificationKeys(publicKey, kid,
                    properties.jwt().local().previousPublicKeyPaths());
            return new KeyMaterial(privateKey, publicKey, kid, keys);
        } catch (Exception ex) {
            throw new IllegalStateException("Could not load or validate configured RSA PEM keys", ex);
        }
    }

    private static List<JwtVerificationKey> verificationKeys(RSAPublicKey publicKey, String kid, String previousPaths)
            throws Exception {
        List<JwtVerificationKey> keys = new ArrayList<>();
        keys.add(new JwtVerificationKey(kid, publicKey));
        addPreviousKeys(keys, previousPaths);
        ensureUniqueKeyIds(keys);
        return List.copyOf(keys);
    }

    private static void validatePair(RSAPublicKey publicKey, RSAPrivateKey privateKey) {
        if (publicKey.getModulus().bitLength() < 3072
                || !publicKey.getModulus().equals(privateKey.getModulus()))
            throw new IllegalStateException("JWT RSA key must be at least 3072 bits and the PEM pair must match");
    }

    private static void addPreviousKeys(List<JwtVerificationKey> keys, String paths) throws Exception {
        for (String previousPath : paths.split(",")) {
            if (previousPath.isBlank()) continue;
            RSAPublicKey previousKey = readPublicKey(Path.of(previousPath.trim()));
            if (previousKey.getModulus().bitLength() < 3072)
                throw new IllegalStateException("Previous JWT RSA key must be at least 3072 bits");
            keys.add(new JwtVerificationKey(keyId(previousKey), previousKey));
        }
    }

    private record KeyMaterial(RSAPrivateKey privateKey, RSAPublicKey publicKey, String kid,
            List<JwtVerificationKey> verificationKeys) { }

    private static RSAPublicKey readPublicKey(Path file) throws Exception {
        return RsaKeyUtils.parsePublicKeyFromPem(Files.readString(file));
    }


    private static String keyId(RSAPublicKey key) throws Exception {
        return HexFormat.of().formatHex(CryptoUtils.sha256(key.getEncoded()), 0, 12);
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
        return RsaKeyUtils.signPs256(privateKey, signingInput);
    }
}
