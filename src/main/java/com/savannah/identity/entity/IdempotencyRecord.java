package com.savannah.identity.entity;
import jakarta.persistence.Version;
import lombok.ToString;
import java.security.MessageDigest;


import com.savannah.identity.entity.BaseEntity;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

@Entity
@Table(name = "IDEMPOTENCY_RECORD")
@Getter
@NoArgsConstructor(access = AccessLevel.PROTECTED)
@ToString(onlyExplicitlyIncluded = true)
public class IdempotencyRecord extends BaseEntity {
    @Version
    @Column(name = "VERSION", nullable = false)
    private long version;


    @JdbcTypeCode(SqlTypes.BINARY)
    @Column(name = "APPLICATION_ID", nullable = false)
    private UUID applicationId;

    @Column(name = "OAUTH_CLIENT_ID", nullable = false)
    private String oauthClientId;

    @Column(name = "OPERATION", nullable = false)
    private String operation;

    @Column(name = "IDEMPOTENCY_KEY", nullable = false)
    private String idempotencyKey;

    @JdbcTypeCode(SqlTypes.BINARY)
    @Column(name = "REQUEST_HASH", nullable = false)
    private byte[] requestHash;

    @Enumerated(EnumType.STRING)
    @Column(name = "STATUS", nullable = false)
    private IdempotencyStatus status;

    @Column(name = "LEASE_UNTIL")
    private Instant leaseUntil;

    @Column(name = "RESPONSE_STATUS")
    private Integer responseStatus;

    @Column(name = "RESPONSE_BODY", length = 4000)
    private String responseBody;

    @Column(name = "COMPLETED_AT")
    private Instant completedAt;

    @Column(name = "FAILED_AT")
    private Instant failedAt;

    public IdempotencyRecord(
            UUID applicationId,
            String oauthClientId,
            String operation,
            String idempotencyKey,
            byte[] requestHash,
            Instant leaseUntil) {
        this.applicationId = applicationId;
        this.oauthClientId = oauthClientId;
        this.operation = operation;
        this.idempotencyKey = idempotencyKey;
        this.requestHash = requestHash.clone();
        this.status = IdempotencyStatus.IN_PROGRESS;
        this.leaseUntil = leaseUntil;
    }

    public byte[] getRequestHash() { return requestHash.clone();
    }

    public boolean hasSameRequest(byte[] candidate) {
        return MessageDigest.isEqual(this.requestHash, candidate);
    }

    public boolean hasActiveLease(Instant now) {
        return status == IdempotencyStatus.IN_PROGRESS && leaseUntil != null && leaseUntil.isAfter(now);
    }

    public void renewLease(Instant newLeaseUntil) {
        this.status = IdempotencyStatus.IN_PROGRESS;
        this.leaseUntil = newLeaseUntil;
        this.failedAt = null;
        this.completedAt = null;
        this.responseStatus = null;
        this.responseBody = null;
    }

    public void complete(int statusCode, String body, Instant now) {
        this.status = IdempotencyStatus.COMPLETED;
        this.responseStatus = statusCode;
        this.responseBody = body;
        this.completedAt = now;
        this.leaseUntil = null;
        this.failedAt = null;
    }

    public void fail(Instant now) {
        this.status = IdempotencyStatus.FAILED;
        this.failedAt = now;
        this.leaseUntil = null;
    }
}
