package com.savannah.identity.service.impl;
import com.savannah.identity.config.IdentityProperties;
import com.savannah.identity.service.IdempotencyCoordinator;
import com.savannah.identity.service.IdempotencyAcquireRaceException;
import com.savannah.identity.service.IdempotencyConflictException;
import java.util.Locale;


import com.savannah.identity.entity.IdempotencyRecord;
import com.savannah.identity.entity.IdempotencyStatus;
import com.savannah.identity.repository.IdempotencyRecordRepository;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;
import org.hibernate.exception.ConstraintViolationException;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

@Service
public class IdempotencyCoordinatorImpl implements IdempotencyCoordinator {

    private final IdempotencyRecordRepository records;
    private final Duration leaseDuration;
    private final Clock clock;

    public IdempotencyCoordinatorImpl(IdempotencyRecordRepository records, Clock clock, IdentityProperties properties) {
        this.records = records;
        this.clock = clock;
        this.leaseDuration = properties.idempotency().lease();
    }

    /**
     * Atomically claims an idempotency scope, returns a replay, or rejects conflicting work.
     * Expired leases can be renewed only when the request fingerprint matches.
     *
     * @param applicationId owning application
     * @param oauthClientId authenticated client identifier
     * @param operation stable operation name
     * @param key caller-provided idempotency key
     * @param requestHash keyed request fingerprint
     * @return acquired, replay, or in-progress decision for the caller
     * @throws IdempotencyConflictException when the key is reused with another request or active work
     * @throws IdempotencyAcquireRaceException when a concurrent first insert wins the unique-key race
     */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public Decision begin(
            UUID applicationId,
            String oauthClientId,
            String operation,
            String key,
            byte[] requestHash) {
        Instant now = Instant.now(clock);
        Optional<IdempotencyRecord> found =
                records.findForUpdate(applicationId, oauthClientId, operation, key);
        return found.isEmpty() ? createRecord(applicationId, oauthClientId, operation, key, requestHash, now)
                : resumeRecord(found.get(), requestHash, now);
    }

    private Decision createRecord(UUID applicationId, String oauthClientId, String operation, String key,
            byte[] requestHash, Instant now) {
        IdempotencyRecord created = new IdempotencyRecord(
                applicationId, oauthClientId, operation, key, requestHash, now.plus(leaseDuration));
        try {
            records.saveAndFlush(created);
            return Decision.acquired(created.getId(), created.getVersion());
        } catch (DataIntegrityViolationException concurrentInsert) {
            if (isScopeUniqueViolation(concurrentInsert))
                throw new IdempotencyAcquireRaceException(concurrentInsert);
            throw concurrentInsert;
        }
    }

    private Decision resumeRecord(IdempotencyRecord record, byte[] requestHash, Instant now) {
        if (!record.hasSameRequest(requestHash)) {
            throw new IdempotencyConflictException("The Idempotency-Key was already used for a different request");
        }
        if (record.getStatus() == IdempotencyStatus.COMPLETED) {
            return Decision.replay(record.getResponseStatus(), record.getResponseBody());
        }
        if (record.hasActiveLease(now)) {
            return Decision.inProgress();
        }

        // FAILED records and expired IN_PROGRESS leases are safe to retry with the same fingerprint.
        record.renewLease(now.plus(leaseDuration));
        records.saveAndFlush(record);
        return Decision.acquired(record.getId(), record.getVersion());
    }

    private boolean isScopeUniqueViolation(DataIntegrityViolationException failure) {
        for (Throwable cause = failure; cause != null; cause = cause.getCause()) {
            if (cause instanceof ConstraintViolationException violation
                    && "UK_IDEMPOTENCY_SCOPE".equalsIgnoreCase(violation.getConstraintName())) {
                return true;
            }
        }
        String detail = failure.getMostSpecificCause().getMessage();
        return detail != null && detail.toUpperCase(Locale.ROOT).contains("UK_IDEMPOTENCY_SCOPE");
    }

    @Transactional
    public void complete(Decision lease, int responseStatus, String responseBody) {
        Instant now = clock.instant();
        var record = records.lockLease(lease.recordId()).orElseThrow();
        if (record.getVersion() != lease.fence() || !record.hasActiveLease(now)) {
            throw new IdempotencyConflictException("Registration lease has expired or changed owner");
        }
        record.complete(responseStatus, responseBody, now);
        records.flush();
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void fail(Decision lease) {
        records.lockLease(lease.recordId())
                .filter(record -> record.getVersion() == lease.fence())
                .filter(record -> record.getStatus() == IdempotencyStatus.IN_PROGRESS)
                .ifPresent(record -> record.fail(clock.instant()));
    }
}