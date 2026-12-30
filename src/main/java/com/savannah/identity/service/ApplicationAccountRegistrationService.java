package com.savannah.identity.service;
import com.savannah.identity.constant.IdentityConstants;
import com.savannah.identity.dto.RegistrationRequest;
import lombok.extern.slf4j.Slf4j;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.ObjectMapper;
import com.savannah.identity.entity.*;
import com.savannah.identity.repository.*;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import java.util.Locale;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;

public interface ApplicationAccountRegistrationService {
    public RegistrationResult register(String authenticatedClientId, String key, RegistrationRequest request);
    public record RegistrationReceipt(UUID applicationAccountId, ApplicationAccountStatus status,
            boolean activationEmailSent) {}

    public record RegistrationResult(int status, String body) {}
}
