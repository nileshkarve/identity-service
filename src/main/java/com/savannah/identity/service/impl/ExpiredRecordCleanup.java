package com.savannah.identity.service.impl;

import com.savannah.identity.entity.ApplicationAuthenticationSession;
import com.savannah.identity.entity.ApplicationLoginRateLimit;
import com.savannah.identity.entity.IdempotencyRecord;
import com.savannah.identity.entity.IdentityChallenge;
import jakarta.persistence.EntityManager;
import jakarta.persistence.LockModeType;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.EnableScheduling;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@EnableScheduling
@RequiredArgsConstructor
@Slf4j
public class ExpiredRecordCleanup {
    private static final int BATCH_SIZE = 100;
    private final EntityManager entities;
    private final Clock clock;

    @Scheduled(fixedDelayString = "${identity.cleanup.interval:PT15M}", initialDelayString = "PT15M")
    @Transactional
    public void clean() {
        Instant now = clock.instant();
        log.info("Starting expired record cleanup");
        int challenges = remove(IdentityChallenge.class, "expiresAt", now.minus(Duration.ofDays(1)));
        int sessions = remove(ApplicationAuthenticationSession.class, "expiresAt", now.minus(Duration.ofDays(1)));
        int limits = remove(ApplicationLoginRateLimit.class, "windowStartedAt", now.minus(Duration.ofDays(1)));
        int receipts = remove(IdempotencyRecord.class, "updatedAt", now.minus(Duration.ofDays(30)));
        log.info("Cleanup selected challenges={}, sessions={}, limits={}, receipts={}", challenges, sessions, limits, receipts);
    }

    private <T> int remove(Class<T> type, String field, Instant cutoff) {
        var criteria = entities.getCriteriaBuilder();
        var query = criteria.createQuery(type);
        var root = query.from(type);
        query.where(criteria.lessThan(root.<Instant>get(field), cutoff));
        query.orderBy(criteria.asc(root.get(field)), criteria.asc(root.get("id")));
        var rows = entities.createQuery(query).setMaxResults(BATCH_SIZE)
                .setLockMode(LockModeType.PESSIMISTIC_WRITE).getResultList();
        rows.forEach(entities::remove);
        return rows.size();
    }
}
