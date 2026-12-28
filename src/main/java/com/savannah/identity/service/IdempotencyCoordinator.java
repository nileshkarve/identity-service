package com.savannah.identity.service;

import com.savannah.identity.entity.IdempotencyRecord;
import com.savannah.identity.entity.IdempotencyStatus;
import com.savannah.identity.repository.IdempotencyRecordRepository;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;
import org.hibernate.exception.ConstraintViolationException;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

@Service
public class IdempotencyCoordinator {

    private final IdempotencyRecordRepository records;
    private final Duration leaseDuration;
    private final Clock clock;

    public IdempotencyCoordinator(
            IdempotencyRecordRepository records,
            Clock clock,
            @Value("${identity.idempotency.lease:PT2M}") Duration leaseDuration) {
        this.records = records;
        this.clock = clock;
        this.leaseDuration = leaseDuration;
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

        if (found.isEmpty()) {
            IdempotencyRecord created = new IdempotencyRecord(
                    applicationId, oauthClientId, operation, key, requestHash, now.plus(leaseDuration));
            try {
                records.saveAndFlush(created);
                return Decision.acquired(created.getId());
            } catch (DataIntegrityViolationException concurrentInsert) {
                if (isScopeUniqueViolation(concurrentInsert)) {
                    // A concurrent first request won the unique-key race. A retry will read its row.
                    throw new IdempotencyAcquireRaceException(concurrentInsert);
                }
                throw concurrentInsert;
            }
        }

        IdempotencyRecord record = found.get();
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
        records.save(record);
        return Decision.acquired(record.getId());
    }

    private boolean isScopeUniqueViolation(DataIntegrityViolationException failure) {
        for (Throwable cause = failure; cause != null; cause = cause.getCause()) {
            if (cause instanceof ConstraintViolationException violation
                    && "UK_IDEMPOTENCY_SCOPE".equalsIgnoreCase(violation.getConstraintName())) {
                return true;
            }
        }
        String detail = failure.getMostSpecificCause().getMessage();
        return detail != null && detail.toUpperCase(java.util.Locale.ROOT).contains("UK_IDEMPOTENCY_SCOPE");
    }

    /**
     * Stores the completed HTTP response for future same-fingerprint replays.
     *
     * @param recordId acquired idempotency row
     * @param responseStatus original HTTP response status
     * @param responseBody original serialized response body
     */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void complete(UUID recordId, int responseStatus, String responseBody) {
        IdempotencyRecord record = records.findById(recordId).orElseThrow();
        record.complete(responseStatus, responseBody, Instant.now(clock));
        records.save(record);
    }

    /** Marks an acquired idempotency operation as failed while retaining its retryable lease state. */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void fail(UUID recordId) {
        records.findById(recordId).ifPresent(record -> {
            record.fail(Instant.now(clock));
            records.save(record);
        });
    }

    public record Decision(
            Kind kind,
            UUID recordId,
            Integer responseStatus,
            String responseBody) {
        static Decision acquired(UUID id) {
            return new Decision(Kind.ACQUIRED, id, null, null);
        }
        static Decision replay(Integer status, String body) {
            return new Decision(Kind.REPLAY, null, status, body);
        }
        static Decision inProgress() {
            return new Decision(Kind.IN_PROGRESS, null, null, null);
        }
    }

    public enum Kind { ACQUIRED, REPLAY, IN_PROGRESS }
}
