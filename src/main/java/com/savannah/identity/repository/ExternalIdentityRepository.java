package com.savannah.identity.repository;

import com.savannah.identity.entity.ExternalIdentity;
import com.savannah.identity.entity.ExternalIdentityKeyHasher;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

public interface ExternalIdentityRepository extends JpaRepository<ExternalIdentity, UUID> {
    Optional<ExternalIdentity> findByIssuerSubjectHash(byte[] issuerSubjectHash);

    default Optional<ExternalIdentity> findByIssuerAndSubject(String issuer, String subject) {
        return findByIssuerSubjectHash(ExternalIdentityKeyHasher.hash(issuer, subject));
    }
}
