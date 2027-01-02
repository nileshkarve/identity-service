package com.savannah.identity.service;

public interface ChallengeTokenService {
    public String createToken();
    public byte[] hash(String token);
}
