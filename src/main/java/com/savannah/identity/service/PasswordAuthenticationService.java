package com.savannah.identity.service;
import com.savannah.identity.entity.ApplicationAccount;
public interface PasswordAuthenticationService {
    ApplicationAccount authenticate(String email, String applicationCode, String rawPassword, String sourceIp);
}
