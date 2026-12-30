package com.savannah.identity.entity;
import lombok.ToString;
import jakarta.persistence.*;
import java.time.Instant;
import java.util.UUID;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;
import org.hibernate.envers.*;
@Entity @Table(name="APP_PASSWORD_CREDENTIAL") @Audited @AuditOverride(forClass=BaseEntity.class) @AuditTable(value="APP_PASSWORD_CREDENTIAL_AUDIT")
@Getter @NoArgsConstructor(access=AccessLevel.PROTECTED)
@ToString(onlyExplicitlyIncluded = true)
public class ApplicationPasswordCredential extends BaseEntity {
    @Version
    @NotAudited
    @Column(name = "VERSION", nullable = false)
    private long version;

    @JdbcTypeCode(SqlTypes.BINARY) @Column(name="APPLICATION_ACCOUNT_ID",nullable=false) private UUID applicationAccountId;
    @NotAudited @Column(name="PASSWORD_HASH",nullable=false) private String passwordHash;
    @Column(name="PASSWORD_CHANGED_AT",nullable=false) private Instant passwordChangedAt;
    @Enumerated(EnumType.STRING) @Column(name="STATUS",nullable=false) private EntityStatus status=EntityStatus.ACTIVE;
    public ApplicationPasswordCredential(UUID accountId,String hash,Instant changedAt) {
        applicationAccountId=accountId;
         passwordHash=hash;
        passwordChangedAt=changedAt;
    }
    public void changePassword(String hash, Instant changedAt) {
        passwordHash=hash;
        passwordChangedAt=changedAt;
    }
}
