package com.savannah.identity.service;
import com.savannah.identity.util.CryptoUtils;
import java.security.SecureRandom;
import org.springframework.stereotype.Service;

public interface ChallengeTokenService {
    public String createToken();
    public byte[] hash(String token);
}
