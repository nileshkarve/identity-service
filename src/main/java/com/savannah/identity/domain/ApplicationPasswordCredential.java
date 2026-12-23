package com.savannah.identity.domain;
import jakarta.persistence.*;
import java.time.Instant;
import java.util.UUID;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;
import org.hibernate.envers.*;
@Entity @Table(name="APPLICATION_PASSWORD_CREDENTIAL") @Audited @AuditOverride(forClass=BaseEntity.class) @AuditTable(value="APPLICATION_PASSWORD_CREDENTIAL_AUDIT")
@Getter @NoArgsConstructor(access=AccessLevel.PROTECTED)
public class ApplicationPasswordCredential extends BaseEntity {
    @JdbcTypeCode(SqlTypes.BINARY) @Column(name="APPLICATION_ACCOUNT_ID",nullable=false) private UUID applicationAccountId;
    @NotAudited @Column(name="PASSWORD_HASH",nullable=false) private String passwordHash;
    @Column(name="PASSWORD_CHANGED_AT",nullable=false) private Instant passwordChangedAt;
    @Column(name="FAILED_ATTEMPTS",nullable=false) private int failedAttempts;
    @Column(name="LAST_FAILED_AT") private Instant lastFailedAt;
    @Column(name="LOCKED_UNTIL") private Instant lockedUntil;
    @Enumerated(EnumType.STRING) @Column(name="STATUS",nullable=false) private EntityStatus status=EntityStatus.ACTIVE;
    public ApplicationPasswordCredential(UUID accountId,String hash,Instant changedAt) {
        applicationAccountId=accountId; passwordHash=hash; passwordChangedAt=changedAt; failedAttempts=0;
    }
    public void changePassword(String hash, Instant changedAt) {
        passwordHash=hash;
        passwordChangedAt=changedAt;
        failedAttempts=0;
        lastFailedAt=null;
        lockedUntil=null;
    }
}
