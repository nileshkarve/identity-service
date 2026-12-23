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
@Entity @Table(name="APPLICATION_ACCOUNT") @Audited @AuditOverride(forClass=BaseEntity.class) @AuditTable(value="APPLICATION_ACCOUNT_AUDIT")
@Getter @NoArgsConstructor(access=AccessLevel.PROTECTED)
public class ApplicationAccount extends BaseEntity {
    @JdbcTypeCode(SqlTypes.BINARY) @Column(name="IDENTITY_USER_ID",nullable=false) private UUID identityUserId;
    @JdbcTypeCode(SqlTypes.BINARY) @Column(name="APPLICATION_ID",nullable=false) private UUID applicationId;
    @Enumerated(EnumType.STRING) @Column(name="STATUS",nullable=false) private ApplicationAccountStatus status=ApplicationAccountStatus.PENDING_VERIFICATION;
    @Column(name="EMAIL_VERIFIED_AT") private Instant emailVerifiedAt;
    @Column(name="REGISTERED_AT",nullable=false) private Instant registeredAt;
    @Column(name="ACTIVATED_AT") private Instant activatedAt;
    public ApplicationAccount(UUID userId,UUID appId,Instant registeredAt) { identityUserId=userId; applicationId=appId; this.registeredAt=registeredAt; }
    public void activate(Instant now) {
        if(status!=ApplicationAccountStatus.PENDING_VERIFICATION) throw new IllegalStateException("Only pending application accounts can be activated");
        status=ApplicationAccountStatus.ACTIVE; emailVerifiedAt=now; activatedAt=now;
    }
    public void changeStatus(ApplicationAccountStatus value) { status=value; }
}