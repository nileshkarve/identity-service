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

@Entity
@Table(name = "APPLICATION_ACCOUNT")
@Audited
@AuditOverride(forClass = BaseEntity.class)
@AuditTable(value = "APPLICATION_ACCOUNT_AUDIT")
@Getter
@NoArgsConstructor(access = AccessLevel.PROTECTED)
public class ApplicationAccount extends BaseEntity {
    @jakarta.persistence.Column(name = "FAILED_LOGIN_ATTEMPTS", nullable = false)
    private int failedLoginAttempts;

    @jakarta.persistence.Column(name = "LAST_FAILED_LOGIN_AT")
    private java.time.Instant lastFailedLoginAt;

    @jakarta.persistence.Column(name = "LOCKED_UNTIL")
    private java.time.Instant lockedUntil;

    @JdbcTypeCode(SqlTypes.BINARY)
    @Column(name = "IDENTITY_USER_ID", nullable = false)
    private UUID identityUserId;
    @JdbcTypeCode(SqlTypes.BINARY)
    @Column(name = "APPLICATION_ID", nullable = false)
    private UUID applicationId;
    @Enumerated(EnumType.STRING)
    @Column(name = "STATUS", nullable = false)
    private ApplicationAccountStatus status = ApplicationAccountStatus.PENDING_VERIFICATION;
    @Column(name = "EMAIL_VERIFIED_AT")
    private Instant emailVerifiedAt;
    @Column(name = "REGISTERED_AT", nullable = false)
    private Instant registeredAt;
    @Column(name = "ACTIVATED_AT")
    private Instant activatedAt;

    public ApplicationAccount(UUID userId, UUID appId, Instant registeredAt) {
        identityUserId = userId;
        applicationId = appId;
        this.registeredAt = registeredAt;
    }

    public ApplicationAccount(UUID userId, UUID appId, ApplicationAccountStatus status) {
        this(userId, appId, Instant.now());
        this.status = status;
    }

    public void activate(Instant now) {
        if (status != ApplicationAccountStatus.PENDING_VERIFICATION)
            throw new IllegalStateException("Only pending application accounts can be activated");
        status = ApplicationAccountStatus.ACTIVE;
        emailVerifiedAt = now;
        activatedAt = now;
    }

    public void activateForGoogle(Instant now) {
        if (status == ApplicationAccountStatus.DISABLED || status == ApplicationAccountStatus.LOCKED
                || status == ApplicationAccountStatus.DELETED) {
            throw new IllegalStateException("Application account is not eligible for Google authentication");
        }
        status = ApplicationAccountStatus.ACTIVE;
        emailVerifiedAt = now;
        if (activatedAt == null) activatedAt = now;
    }

    public void changeStatus(ApplicationAccountStatus value) {
        status = value;
    }

    public boolean isTemporarilyLocked(java.time.Instant now) {
        return this.lockedUntil != null && this.lockedUntil.isAfter(now);
    }

    public void recordFailedLogin(java.time.Instant now, java.time.Instant lockUntil) {
        this.failedLoginAttempts++;
        this.lastFailedLoginAt = now;
        this.lockedUntil = lockUntil;
    }

    public void resetFailedLogins() {
        this.failedLoginAttempts = 0;
        this.lastFailedLoginAt = null;
        this.lockedUntil = null;
    }

}
