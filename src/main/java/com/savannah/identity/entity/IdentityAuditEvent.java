package com.savannah.identity.entity;
import jakarta.persistence.*;
import java.time.Instant;
import java.util.UUID;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.annotations.UuidGenerator;
import org.hibernate.type.SqlTypes;
@Entity @Table(name="IDENTITY_AUDIT_EVENT") @Getter @NoArgsConstructor(access=AccessLevel.PROTECTED)
public class IdentityAuditEvent {
    @Id @GeneratedValue @UuidGenerator(style=UuidGenerator.Style.VERSION_7) @JdbcTypeCode(SqlTypes.BINARY)
    @Column(name="ID",nullable=false) private UUID id;
    @Enumerated(EnumType.STRING) @Column(name="ACTOR_TYPE",nullable=false) private ActorType actorType;
    @JdbcTypeCode(SqlTypes.BINARY) @Column(name="ACTOR_USER_ID") private UUID actorUserId;
    @JdbcTypeCode(SqlTypes.BINARY) @Column(name="APPLICATION_ACCOUNT_ID") private UUID applicationAccountId;
    @Column(name="ACTOR_CLIENT_ID") private String actorClientId;
    @JdbcTypeCode(SqlTypes.BINARY) @Column(name="APPLICATION_ID") private UUID applicationId;
    @Enumerated(EnumType.STRING) @Column(name="EVENT_TYPE",nullable=false) private AuditEventType eventType;
    @Enumerated(EnumType.STRING) @Column(name="OUTCOME",nullable=false) private AuditOutcome outcome;
    @Column(name="OCCURRED_AT",nullable=false) private Instant occurredAt;
    @Column(name="SAFE_METADATA") private String safeMetadata;
    public IdentityAuditEvent(ActorType actorType,UUID actorUserId,UUID accountId,UUID applicationId,String clientId,
            AuditEventType eventType,AuditOutcome outcome,Instant occurredAt,String safeMetadata) {
        this.actorType=actorType;
         this.actorUserId=actorUserId;
         applicationAccountId=accountId;
        this.applicationId=applicationId;
        actorClientId=clientId;
         this.eventType=eventType;
         this.outcome=outcome;
         this.occurredAt=occurredAt;
        this.safeMetadata=safeMetadata;
    }
}
