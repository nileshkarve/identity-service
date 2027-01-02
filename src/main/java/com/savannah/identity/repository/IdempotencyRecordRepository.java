package com.savannah.identity.repository;

import com.savannah.identity.entity.IdempotencyRecord;
import jakarta.persistence.LockModeType;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface IdempotencyRecordRepository extends JpaRepository<IdempotencyRecord, UUID> {

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select r from IdempotencyRecord r where r.id = :id")
    Optional<IdempotencyRecord> lockLease(@Param("id") UUID id);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("""
        select record
          from IdempotencyRecord record
         where record.applicationId = :applicationId
           and record.oauthClientId = :oauthClientId
           and record.operation = :operation
           and record.idempotencyKey = :idempotencyKey
        """)
    Optional<IdempotencyRecord> findForUpdate(
            @Param("applicationId") UUID applicationId,
            @Param("oauthClientId") String oauthClientId,
            @Param("operation") String operation,
            @Param("idempotencyKey") String idempotencyKey);
}
