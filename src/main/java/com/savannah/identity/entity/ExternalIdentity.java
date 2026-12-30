package com.savannah.identity.entity;
import jakarta.persistence.Version;
import lombok.ToString;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;

import com.savannah.identity.util.ExternalIdentityKeyHasher;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.PrePersist;
import jakarta.persistence.PreUpdate;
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
@Table(name = "EXTERNAL_IDENTITY")
@Audited
@AuditOverride(forClass = BaseEntity.class)
@AuditTable(value = "EXTERNAL_IDENTITY_AUDIT")
@Getter
@NoArgsConstructor(access = AccessLevel.PROTECTED)
@ToString(onlyExplicitlyIncluded = true)
public class ExternalIdentity extends BaseEntity {
    @Version
    @NotAudited
    @Column(name = "VERSION", nullable = false)
    private long version;


    @JdbcTypeCode(SqlTypes.BINARY)
    @Column(name = "IDENTITY_USER_ID", nullable = false)
    private UUID identityUserId;

    @Column(name = "ISSUER", nullable = false)
    private String issuer;

    @Column(name = "SUBJECT", nullable = false)
    private String subject;

    @Getter(AccessLevel.NONE)
    @NotAudited
    @JdbcTypeCode(SqlTypes.BINARY)
    @Column(name = "ISSUER_SUBJECT_HASH", nullable = false)
    private byte[] issuerSubjectHash;

    @Column(name = "PROVIDER_EMAIL")
    private String providerEmail;

    @Column(name = "EMAIL_VERIFIED", nullable = false)
    private boolean emailVerified;

    @Enumerated(EnumType.STRING)
    @Column(name = "STATUS", nullable = false)
    private EntityStatus status;

    @Column(name = "LINKED_AT")
    private Instant linkedAt;

    @Column(name = "UNLINKED_AT")
    private Instant unlinkedAt;

    public ExternalIdentity(UUID identityUserId, String issuer, String subject, Instant linkedAt) {
        this.identityUserId = identityUserId;
        this.issuer = issuer;
        this.subject = subject;
        this.status = EntityStatus.ACTIVE;
        this.emailVerified = false;
        this.linkedAt = linkedAt;
        this.issuerSubjectHash = ExternalIdentityKeyHasher.hash(issuer, subject);
    }

    public ExternalIdentity(UUID identityUserId, String issuer, String subject, String providerEmail,
            boolean emailVerified, Instant linkedAt) {
        this(identityUserId, issuer, subject, linkedAt);
        this.providerEmail = providerEmail;
        this.emailVerified = emailVerified;
        this.linkedAt = linkedAt;
    }

    public void unlink(Instant now) {
        if (status == EntityStatus.ACTIVE) {
            status = EntityStatus.DISABLED;
            unlinkedAt = now;
        }
    }

    public void relink(UUID userId, Instant now) {
        if (!identityUserId.equals(userId)) {
            throw new IllegalArgumentException("Provider subject cannot be transferred to another identity");
        }
        if (status != EntityStatus.DISABLED) {
            throw new IllegalStateException("Only a disabled provider identity can be relinked");
        }
        status = EntityStatus.ACTIVE;
        linkedAt = now;
        unlinkedAt = null;
    }

    /**
     * Returns a defensive copy because byte arrays are mutable.
     */
    public byte[] getIssuerSubjectHash() {
        return issuerSubjectHash == null ? null : issuerSubjectHash.clone();
    }

    @PrePersist
    @PreUpdate
    private void refreshIssuerSubjectHash() {
        this.issuerSubjectHash = ExternalIdentityKeyHasher.hash(issuer, subject);
    }
}
