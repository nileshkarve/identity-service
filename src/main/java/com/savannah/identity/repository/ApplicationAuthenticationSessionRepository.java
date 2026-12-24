package com.savannah.identity.repository;

import com.savannah.identity.domain.ApplicationAuthenticationSession;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface ApplicationAuthenticationSessionRepository extends JpaRepository<ApplicationAuthenticationSession, UUID> {
    Optional<ApplicationAuthenticationSession> findByApplicationIdAndSessionReferenceHash(UUID appId, byte[] hash);
}
