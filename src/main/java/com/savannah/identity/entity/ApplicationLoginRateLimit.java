package com.savannah.identity.entity;
import jakarta.persistence.Version;
import lombok.ToString;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

@Entity
@Table(name = "APPLICATION_LOGIN_RATE_LIMIT")
@Getter
@NoArgsConstructor(access = AccessLevel.PROTECTED)
@ToString(onlyExplicitlyIncluded = true)
public class ApplicationLoginRateLimit extends BaseEntity {
    @Version
    @Column(name = "VERSION", nullable = false)
    private long version;


    @JdbcTypeCode(SqlTypes.BINARY)
    @Column(name = "APPLICATION_ACCOUNT_ID", nullable = false)
    private UUID applicationAccountId;

    @JdbcTypeCode(SqlTypes.BINARY)
    @Column(name = "SOURCE_IP_HASH", nullable = false)
    private byte[] sourceIpHash;

    @Column(name = "WINDOW_STARTED_AT", nullable = false)
    private Instant windowStartedAt;

    @Column(name = "ATTEMPT_COUNT", nullable = false)
    private int attemptCount;

    @Column(name = "LAST_ATTEMPT_AT", nullable = false)
    private Instant lastAttemptAt;

    public ApplicationLoginRateLimit(
            UUID applicationAccountId, byte[] sourceIpHash, Instant now) {
        this.applicationAccountId = applicationAccountId;
        this.sourceIpHash = sourceIpHash.clone();
        this.windowStartedAt = now;
        this.attemptCount = 1;
        this.lastAttemptAt = now;
    }

    public byte[] getSourceIpHash() { return sourceIpHash.clone();
    }

    public void recordAttempt(Instant now, Instant newWindowStart) {
        if (newWindowStart != null) {
            this.windowStartedAt = newWindowStart;
            this.attemptCount = 1;
        } else {
            this.attemptCount++;
        }
        this.lastAttemptAt = now;
    }
}
