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
@Entity @Table(name="EXTERNAL_IDENTITY") @Audited @AuditOverride(forClass=BaseEntity.class) @AuditTable(value="EXTERNAL_IDENTITY_AUDIT")
@Getter @NoArgsConstructor(access=AccessLevel.PROTECTED)
public class ExternalIdentity extends BaseEntity {
    @JdbcTypeCode(SqlTypes.BINARY) @Column(name="IDENTITY_USER_ID",nullable=false) private UUID identityUserId;
    @Column(name="ISSUER",nullable=false) private String issuer;
    @Column(name="SUBJECT",nullable=false) private String subject;
    @Column(name="PROVIDER_EMAIL") private String providerEmail;
    @Column(name="EMAIL_VERIFIED",nullable=false) private boolean emailVerified;
    @Enumerated(EnumType.STRING) @Column(name="STATUS",nullable=false) private EntityStatus status;
    @Column(name="LINKED_AT") private Instant linkedAt;
    @Column(name="UNLINKED_AT") private Instant unlinkedAt;
}