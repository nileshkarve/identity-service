package com.savannah.identity.service;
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
import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

public interface IdempotencyCoordinator {
    public Decision begin( UUID applicationId, String oauthClientId, String operation, String key, byte[] requestHash);
    public void complete(UUID recordId, int responseStatus, String responseBody);
    public void fail(UUID recordId);
    public record Decision(
            Kind kind,
            UUID recordId,
            Integer responseStatus,
            String responseBody) {
        public static Decision acquired(UUID id) {
            return new Decision(Kind.ACQUIRED, id, null, null);
        }
        public static Decision replay(Integer status, String body) {
            return new Decision(Kind.REPLAY, null, status, body);
        }
        public static Decision inProgress() {
            return new Decision(Kind.IN_PROGRESS, null, null, null);
        }
    }

    public enum Kind { ACQUIRED, REPLAY, IN_PROGRESS }
}
