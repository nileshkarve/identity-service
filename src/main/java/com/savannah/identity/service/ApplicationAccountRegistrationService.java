package com.savannah.identity.service;
import com.savannah.identity.dto.RegistrationRequest;
import com.savannah.identity.entity.*;
import com.savannah.identity.repository.*;
import java.util.UUID;

public interface ApplicationAccountRegistrationService {
    public RegistrationResult register(String authenticatedClientId, String key, RegistrationRequest request);
    public record RegistrationReceipt(UUID applicationAccountId, ApplicationAccountStatus status,
            boolean activationEmailSent) {}

    public record RegistrationResult(int status, String body) {}
}
