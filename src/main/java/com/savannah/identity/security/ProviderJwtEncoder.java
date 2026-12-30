package com.savannah.identity.security;
import lombok.RequiredArgsConstructor;
import com.nimbusds.jose.JOSEObjectType;


import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.jca.JCAContext;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.time.Instant;
import java.util.Date;
import java.util.Map;
import java.util.Set;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;

@RequiredArgsConstructor
public final class ProviderJwtEncoder implements JwtEncoder {
    private final JwtSigningProvider provider;
    
    @Override public Jwt encode(JwtEncoderParameters parameters) {
        try {
            JWSHeader header=new JWSHeader.Builder(JWSAlgorithm.PS256).keyID(provider.keyId()).type(JOSEObjectType.JWT).build();
            JWTClaimsSet.Builder claims=new JWTClaimsSet.Builder();
            parameters.getClaims().getClaims().forEach((key,value)->claims.claim(key, value instanceof Instant instant ? Date.from(instant) : value));
            SignedJWT signed=new SignedJWT(header,claims.build());
            signed.sign(new JWSSigner() {
                @Override public Set<JWSAlgorithm> supportedJWSAlgorithms() { return Set.of(JWSAlgorithm.PS256);
                }
                @Override public JCAContext getJCAContext() { return new JCAContext();
                }
                @Override public Base64URL sign(JWSHeader h, byte[] input) throws JOSEException {
                    try { return Base64URL.encode(provider.sign(input));
                    }
                    catch (RuntimeException e) { throw new JOSEException("JWT signing provider failed",e);
                    }
                }
            });
            String compact=signed.serialize();
            Map<String,Object> claimMap=parameters.getClaims().getClaims();
            return Jwt.withTokenValue(compact).headers(h->h.putAll(signed.getHeader().toJSONObject())).claims(c->c.putAll(claimMap)).build();
        } catch (Exception ex) { throw new IllegalStateException("Could not encode PS256 JWT",ex);
        }
    }
}
