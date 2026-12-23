package com.savannah.identity.service;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;
import org.springframework.stereotype.Service;
@Service
public class ChallengeTokenService {
    private final SecureRandom random=new SecureRandom();
    public String createToken() {
        byte[] bytes=new byte[32]; random.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
    public byte[] hash(String token) {
        try { return MessageDigest.getInstance("SHA-256").digest(token.getBytes(java.nio.charset.StandardCharsets.UTF_8)); }
        catch(NoSuchAlgorithmException ex) { throw new IllegalStateException("SHA-256 is unavailable",ex); }
    }
    public boolean matches(String token,byte[] expectedHash) { return MessageDigest.isEqual(hash(token),expectedHash); }
}