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
@Entity @Table(name="IDENTITY_CHALLENGE") @Audited @AuditOverride(forClass=BaseEntity.class) @AuditTable(value="IDENTITY_CHALLENGE_AUDIT")
@Getter @NoArgsConstructor(access=AccessLevel.PROTECTED)
@ToString(onlyExplicitlyIncluded = true)
public class IdentityChallenge extends BaseEntity {
    @Version
    @NotAudited
    @Column(name = "VERSION", nullable = false)
    private long version;

    @JdbcTypeCode(SqlTypes.BINARY) @Column(name="IDENTITY_USER_ID",nullable=false) private UUID identityUserId;
    @JdbcTypeCode(SqlTypes.BINARY) @Column(name="APPLICATION_ACCOUNT_ID") private UUID applicationAccountId;
    @Enumerated(EnumType.STRING) @Column(name="PURPOSE",nullable=false) private ChallengePurpose purpose;
    @Column(name="TARGET_EMAIL") private String targetEmail;
    @NotAudited @JdbcTypeCode(SqlTypes.BINARY) @Column(name="TOKEN_HASH",nullable=false) private byte[] tokenHash;
    @Enumerated(EnumType.STRING) @Column(name="STATUS",nullable=false) private ChallengeStatus status=ChallengeStatus.ACTIVE;
    @Column(name="ATTEMPTS",nullable=false) private int attempts;
    @Column(name="MAX_ATTEMPTS",nullable=false) private int maxAttempts;
    @Column(name="EXPIRES_AT",nullable=false) private Instant expiresAt;
    @Column(name="CONSUMED_AT") private Instant consumedAt;
    @Column(name="REVOKED_AT") private Instant revokedAt;
    public IdentityChallenge(UUID userId,UUID accountId,ChallengePurpose purpose,String email,byte[] tokenHash,Instant expiresAt) {
        identityUserId=userId;
         applicationAccountId=accountId;
         this.purpose=purpose;
        targetEmail=email;
        this.tokenHash=tokenHash.clone();
         this.expiresAt=expiresAt;
        maxAttempts=5;
    }
    public byte[] getTokenHash() { return tokenHash.clone();
    }
    public boolean isRedeemable(Instant now) { return status==ChallengeStatus.ACTIVE && now.isBefore(expiresAt) && attempts<maxAttempts;
    }
    public void consume(Instant now) { if(!isRedeemable(now)) throw new IllegalStateException("Challenge is not redeemable");
     status=ChallengeStatus.CONSUMED;
     consumedAt=now;
    }
    public void recordFailedAttempt(Instant now) {
        if (status != ChallengeStatus.ACTIVE || !now.isBefore(expiresAt)) return;
        attempts++;
        if (attempts >= maxAttempts) { status = ChallengeStatus.REVOKED;
         revokedAt = now;
        }
    }
    public void expireIfNeeded(Instant now) {
        if (status == ChallengeStatus.ACTIVE && !now.isBefore(expiresAt)) status = ChallengeStatus.EXPIRED;
    }
    public void revoke(Instant now) { if(status==ChallengeStatus.ACTIVE) { status=ChallengeStatus.REVOKED;
     revokedAt=now;
    } }
}
