package com.savannah.identity.security;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.util.UUID;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

@Component
@Profile("bdd")
public class TestJwtSigningProvider implements JwtSigningProvider {
    private final RSAPrivateKey privateKey; private final RSAPublicKey publicKey; private final String kid=UUID.randomUUID().toString();
    public TestJwtSigningProvider() {
        try { KeyPairGenerator gen=KeyPairGenerator.getInstance("RSA"); gen.initialize(3072); KeyPair pair=gen.generateKeyPair();
            privateKey=(RSAPrivateKey)pair.getPrivate(); publicKey=(RSAPublicKey)pair.getPublic(); }
        catch(Exception ex){throw new IllegalStateException("Could not create BDD RSA key",ex);}
    }
    @Override public String keyId(){return kid;}
    @Override public RSAPublicKey publicKey(){return publicKey;}
    @Override public byte[] sign(byte[] input){
        try { Signature s=Signature.getInstance("RSASSA-PSS"); s.setParameter(new PSSParameterSpec("SHA-256","MGF1", MGF1ParameterSpec.SHA256,32,1)); s.initSign(privateKey);s.update(input);return s.sign(); }
        catch(Exception ex){throw new IllegalStateException("BDD PS256 signing failed",ex);}
    }
}

