package com.savannah.identity.service.impl;
import com.savannah.identity.service.*;
import com.savannah.identity.util.CryptoUtils;
import java.security.SecureRandom;
import org.springframework.stereotype.Service;
@Service
public class ChallengeTokenServiceImpl implements ChallengeTokenService {
    private final SecureRandom random = new SecureRandom();
    public String createToken() { return CryptoUtils.randomBase64UrlToken(random, 32); }
    public byte[] hash(String token) { return CryptoUtils.sha256(token); }
}
