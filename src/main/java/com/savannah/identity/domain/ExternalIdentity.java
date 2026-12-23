package com.savannah.identity.domain;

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
import org.hibernate.type.SqlTypes;

@Entity
@Table(name = "EXTERNAL_IDENTITY")
@Audited
@AuditOverride(forClass = BaseEntity.class)
@AuditTable(value = "EXTERNAL_IDENTITY_AUDIT")
@Getter
@NoArgsConstructor(access = AccessLevel.PROTECTED)
public class ExternalIdentity extends BaseEntity {

    @JdbcTypeCode(SqlTypes.BINARY)
    @Column(name = "IDENTITY_USER_ID", nullable = false)
    private UUID identityUserId;

    @Column(name = "ISSUER", nullable = false)
    private String issuer;

    @Column(name = "SUBJECT", nullable = false)
    private String subject;

    @Getter(AccessLevel.NONE)
    @JdbcTypeCode(SqlTypes.BINARY)
    @Column(name = "ISSUER_SUBJECT_HASH", nullable = false)
    private byte[] issuerSubjectHash;

    @Column(name = "PROVIDER_EMAIL")
    private String providerEmail;

    @Column(name = "EMAIL_VERIFIED", nullable = false)
    private boolean emailVerified;

    @jakarta.persistence.Enumerated(jakarta.persistence.EnumType.STRING)
    @Column(name = "STATUS", nullable = false)
    private EntityStatus status;

    @Column(name = "LINKED_AT")
    private Instant linkedAt;

    @Column(name = "UNLINKED_AT")
    private Instant unlinkedAt;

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
