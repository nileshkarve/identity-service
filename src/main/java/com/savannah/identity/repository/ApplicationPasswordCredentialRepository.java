package com.savannah.identity.repository;
import com.savannah.identity.entity.ApplicationPasswordCredential;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
public interface ApplicationPasswordCredentialRepository extends JpaRepository<ApplicationPasswordCredential,UUID> {
    Optional<ApplicationPasswordCredential> findByApplicationAccountId(UUID accountId);
}
