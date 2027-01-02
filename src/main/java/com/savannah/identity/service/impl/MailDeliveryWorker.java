package com.savannah.identity.service.impl;

import com.savannah.identity.service.ChallengeService;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;
import java.util.UUID;
import lombok.extern.slf4j.Slf4j;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mail.MailException;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

@Service
@Slf4j
public class MailDeliveryWorker {
    private static final int BATCH = 20;
    private static final int MAX_ATTEMPTS = 6;
    private final JdbcTemplate jdbc;
    private final MailOutbox outbox;
    private final JavaMailSender sender;
    private final ChallengeService challenges;
    private final Clock clock;
    private final TransactionTemplate transactions;

    public MailDeliveryWorker(JdbcTemplate jdbc, MailOutbox outbox, JavaMailSender sender,
            ChallengeService challenges, Clock clock, PlatformTransactionManager manager) {
        this.jdbc = jdbc;
        this.outbox = outbox;
        this.sender = sender;
        this.challenges = challenges;
        this.clock = clock;
        this.transactions = new TransactionTemplate(manager);
        this.transactions.setPropagationBehavior(org.springframework.transaction.TransactionDefinition.PROPAGATION_REQUIRES_NEW);
    }

    @Scheduled(fixedDelayString = "${identity.outbox.delay:PT5S}", initialDelayString = "${identity.outbox.initial-delay:PT5S}")
    public void dispatch() {
        if (org.springframework.transaction.support.TransactionSynchronizationManager.isActualTransactionActive()) {
            throw new IllegalStateException("Mail dispatch requires a transaction-free caller");
        }
        log.debug("Polling due mail");
        var due = jdbc.queryForList("SELECT ID FROM MAIL_OUTBOX WHERE STATUS = 'PENDING' "
                + "AND AVAILABLE_AT <= ? ORDER BY AVAILABLE_AT, ID LIMIT 20", String.class, now());
        for (String id : due) {
            String owner = UUID.randomUUID().toString();
            var lease = transactions.execute(status -> claim(id, owner));
            if (lease != null) processLease(lease);
        }
        purge();
        log.debug("Mail poll finished with {} candidates", due.size());
    }

    private Lease claim(String id, String owner) {
        int count = jdbc.update("UPDATE MAIL_OUTBOX SET OWNER_ID = ?, AVAILABLE_AT = ?, ATTEMPTS = ATTEMPTS + 1 "
                + "WHERE ID = ? AND STATUS = 'PENDING' AND AVAILABLE_AT <= ?", owner,
                Timestamp.from(clock.instant().plus(Duration.ofMinutes(2))), id, now());
        if (count == 0) return null;
        return jdbc.queryForObject("SELECT PAYLOAD, ATTEMPTS, EXPIRES_AT FROM MAIL_OUTBOX WHERE ID = ?",
                (row, index) -> new Lease(id, owner, row.getString(1), row.getInt(2),
                        row.getTimestamp(3).toInstant()), id);
    }

    private void processLease(Lease lease) {
        if (lease.attempts() > MAX_ATTEMPTS) {
            finish(lease, "FAILED");
            return;
        }
        try {
            deliver(lease);
        } catch (RuntimeException failure) {
            log.error("Outbox processing failed, category={}", failure.getClass().getSimpleName());
            retry(lease);
        }
    }

    private void deliver(Lease lease) {
        if (!clock.instant().isBefore(lease.expiry())) {
            finish(lease, "EXPIRED");
            return;
        }
        var payload = outbox.decrypt(lease.id(), lease.payload());
        if (challenges.findByRawToken(payload.token()).filter(value -> value.isRedeemable(clock.instant())).isEmpty()) {
            finish(lease, "CANCELLED");
            return;
        }
        send(lease, payload);
    }

    private void send(Lease lease, MailOutbox.Payload payload) {
        try {
            sender.send(payload.message());
        } catch (MailException failure) {
            retry(lease);
            return;
        }
        finish(lease, "DELIVERED");
    }

    private void retry(Lease lease) {
        if (lease.attempts() >= MAX_ATTEMPTS) {
            finish(lease, "FAILED");
            return;
        }
        var next = clock.instant().plusSeconds(15L << (lease.attempts() - 1));
        int count = jdbc.update("UPDATE MAIL_OUTBOX SET OWNER_ID = NULL, AVAILABLE_AT = ? "
                + "WHERE ID = ? AND OWNER_ID = ?", Timestamp.from(next), lease.id(), lease.owner());
        log.warn("SMTP delivery deferred, attempt={}, rows={}", lease.attempts(), count);
    }

    private void finish(Lease lease, String outcome) {
        int count = jdbc.update("UPDATE MAIL_OUTBOX SET PAYLOAD = NULL, OWNER_ID = NULL, STATUS = ? "
                + "WHERE ID = ? AND OWNER_ID = ?", outcome, lease.id(), lease.owner());
        log.info("Mail delivery outcome={}, attempt={}, rows={}", outcome, lease.attempts(), count);
    }

    private Timestamp now() {
        return Timestamp.from(clock.instant());
    }

    private void purge() {
        jdbc.update("DELETE FROM MAIL_OUTBOX WHERE EXPIRES_AT < ? LIMIT " + BATCH,
                Timestamp.from(clock.instant().minus(Duration.ofDays(7))));
    }

    private record Lease(String id, String owner, String payload, int attempts, java.time.Instant expiry) { }
}
