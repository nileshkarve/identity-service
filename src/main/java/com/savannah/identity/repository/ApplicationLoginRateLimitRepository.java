package com.savannah.identity.repository;

import com.savannah.identity.domain.ApplicationLoginRateLimit;
import jakarta.persistence.LockModeType;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface ApplicationLoginRateLimitRepository
        extends JpaRepository<ApplicationLoginRateLimit, UUID> {

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("""
        select rateLimit
          from ApplicationLoginRateLimit rateLimit
         where rateLimit.applicationAccountId = :accountId
           and rateLimit.sourceIpHash = :sourceIpHash
        """)
    Optional<ApplicationLoginRateLimit> findForUpdate(
            @Param("accountId") UUID accountId,
            @Param("sourceIpHash") byte[] sourceIpHash);
}
