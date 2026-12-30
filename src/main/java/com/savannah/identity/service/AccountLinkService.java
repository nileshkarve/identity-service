package com.savannah.identity.service;
import com.savannah.identity.entity.*;
import com.savannah.identity.repository.*;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

public interface AccountLinkService {
    public void request(String authenticatedEmail, String applicationCode);
    public boolean complete(String authenticatedEmail, String token, String issuer, String subject, String providerEmail, boolean emailVerified);
    public void unlink(String authenticatedEmail, String issuer, String subject);
}
