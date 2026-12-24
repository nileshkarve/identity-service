package com.savannah.identity.domain;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.envers.AuditOverride;
import org.hibernate.envers.AuditTable;
import org.hibernate.envers.Audited;
import org.hibernate.envers.NotAudited;
import org.hibernate.type.SqlTypes;

@Entity
@Table(name = "APP_AUTH_SESSION")
@Audited
@AuditOverride(forClass = BaseEntity.class)
@AuditTable("APP_AUTH_SESSION_AUDIT")
@Getter
@NoArgsConstructor(access = AccessLevel.PROTECTED)
public class ApplicationAuthenticationSession extends BaseEntity {
    @JdbcTypeCode(SqlTypes.BINARY)
    @Column(name = "APPLICATION_ACCOUNT_ID", nullable = false)
    private UUID applicationAccountId;
    @JdbcTypeCode(SqlTypes.BINARY)
    @Column(name = "APPLICATION_ID", nullable = false)
    private UUID applicationId;
    @NotAudited
    @JdbcTypeCode(SqlTypes.BINARY)
    @Column(name = "SESSION_REFERENCE_HASH", nullable = false, length = 32)
    private byte[] sessionReferenceHash;
    @Column(name = "AUTH_METHOD", nullable = false, length = 32)
    private String authMethod;
    @Column(name = "EXPIRES_AT", nullable = false)
    private Instant expiresAt;
    @Column(name = "REVOKED_AT")
    private Instant revokedAt;
    @Column(name = "LAST_USED_AT")
    private Instant lastUsedAt;

    public ApplicationAuthenticationSession(UUID accountId, UUID appId, byte[] hash, String method, Instant expiresAt) {
        this.applicationAccountId = accountId;
        this.applicationId = appId;
        this.sessionReferenceHash = hash.clone();
        this.authMethod = method;
        this.expiresAt = expiresAt;
    }

    public boolean isUsableAt(Instant now) { return revokedAt == null && expiresAt.isAfter(now); }
    public void touch(Instant now) { lastUsedAt = now; }
    public void revoke(Instant now) { revokedAt = now; }
}
