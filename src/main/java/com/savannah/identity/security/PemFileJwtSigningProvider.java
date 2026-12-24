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
import java.util.Base64;
import java.util.HexFormat;
import org.springframework.stereotype.Component;
import org.springframework.context.annotation.Profile;

@Component
@Profile("local")
public class PemFileJwtSigningProvider implements JwtSigningProvider {
    private final RSAPrivateKey privateKey;
    private final RSAPublicKey publicKey;
    private final String kid;

    public PemFileJwtSigningProvider(org.springframework.core.env.Environment env) {
        try {
            String privatePath = env.getProperty("identity.jwt.local.private-key-path");
            String publicPath = env.getProperty("identity.jwt.local.public-key-path");
            if (privatePath == null || publicPath == null) throw new IllegalStateException("JWT PEM key paths must be configured");
            KeyFactory factory = KeyFactory.getInstance("RSA");
            this.privateKey = (RSAPrivateKey) factory.generatePrivate(new PKCS8EncodedKeySpec(readPem(Path.of(privatePath), "PRIVATE KEY")));
            this.publicKey = (RSAPublicKey) factory.generatePublic(new X509EncodedKeySpec(readPem(Path.of(publicPath), "PUBLIC KEY")));
            if (publicKey.getModulus().bitLength() < 3072 || !publicKey.getModulus().equals(privateKey.getModulus()))
                throw new IllegalStateException("JWT RSA key must be at least 3072 bits and the PEM pair must match");
            this.kid = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(publicKey.getEncoded()), 0, 12);
        } catch (Exception ex) { throw new IllegalStateException("Could not load or validate configured RSA PEM key pair", ex); }
    }
    private static byte[] readPem(Path file, String type) throws Exception {
        String pem = Files.readString(file);
        return Base64.getMimeDecoder().decode(pem.replace("-----BEGIN " + type + "-----", "").replace("-----END " + type + "-----", ""));
    }
    @Override public String keyId() { return kid; }
    @Override public RSAPublicKey publicKey() { return publicKey; }
    @Override public byte[] sign(byte[] signingInput) {
        try {
            Signature signature = Signature.getInstance("RSASSA-PSS");
            signature.setParameter(new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1));
            signature.initSign(privateKey); signature.update(signingInput); return signature.sign();
        } catch (Exception ex) { throw new IllegalStateException("PS256 signing failed", ex); }
    }
}
