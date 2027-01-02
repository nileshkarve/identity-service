package com.savannah.identity.security;
import com.savannah.identity.constant.IdentityConstants;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.util.List;
import java.util.UUID;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

@Component
@Profile("bdd")
public class TestJwtSigningProvider implements JwtSigningProvider {
    private final RSAPrivateKey privateKey;
    private final RSAPublicKey publicKey;
    private final RSAPrivateKey previousPrivateKey;
    private final RSAPublicKey previousPublicKey;
    private final String kid = UUID.randomUUID().toString();
    private final String previousKid = UUID.randomUUID().toString();

    public TestJwtSigningProvider() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance(IdentityConstants.RSA);
            generator.initialize(3072);
            KeyPair current = generator.generateKeyPair();
            KeyPair previous = generator.generateKeyPair();
            privateKey = (RSAPrivateKey) current.getPrivate();
            publicKey = (RSAPublicKey) current.getPublic();
            previousPrivateKey = (RSAPrivateKey) previous.getPrivate();
            previousPublicKey = (RSAPublicKey) previous.getPublic();
        } catch (Exception ex) {
            throw new IllegalStateException("Could not create BDD RSA key pair", ex);
        }
    }

    @Override public String keyId() { return kid;
    }
    @Override public RSAPublicKey publicKey() { return publicKey;
    }
    @Override public List<JwtVerificationKey> verificationKeys() {
        return List.of(new JwtVerificationKey(kid, publicKey), new JwtVerificationKey(previousKid, previousPublicKey));
    }
    public String previousKeyId() { return previousKid;
    }
    public RSAPrivateKey previousPrivateKey() { return previousPrivateKey;
    }
    public RSAPrivateKey currentPrivateKey() { return privateKey;
    }

    @Override
    public byte[] sign(byte[] input) {
        return sign(input, privateKey);
    }

    private static byte[] sign(byte[] input, RSAPrivateKey key) {
        try {
            Signature signature = Signature.getInstance(IdentityConstants.RSASSA_PSS);
            signature.setParameter(new PSSParameterSpec(IdentityConstants.SHA_256, IdentityConstants.MGF1, MGF1ParameterSpec.SHA256, 32, 1));
            signature.initSign(key);
            signature.update(input);
            return signature.sign();
        } catch (Exception ex) {
            throw new IllegalStateException("BDD PS256 signing failed", ex);
        }
    }
}
