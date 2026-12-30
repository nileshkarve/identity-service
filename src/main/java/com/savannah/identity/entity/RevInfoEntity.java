package com.savannah.identity.entity;
import lombok.ToString;
import jakarta.persistence.*;
import java.util.UUID;
import lombok.Getter;
import lombok.NoArgsConstructor;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.envers.RevisionEntity;
import org.hibernate.envers.RevisionNumber;
import org.hibernate.envers.RevisionTimestamp;
import org.hibernate.type.SqlTypes;
@Entity @Table(name="REVINFO") @RevisionEntity(AuditRevisionListener.class)
@Getter @NoArgsConstructor
@ToString(onlyExplicitlyIncluded = true)
public class RevInfoEntity {
    @Id @GeneratedValue(strategy=GenerationType.IDENTITY) @RevisionNumber @Column(name="REV")
    @ToString.Include
    private Long revision;
    @RevisionTimestamp @Column(name="REVTSTMP",nullable=false) private Long revisionTimestamp;
    @Enumerated(EnumType.STRING) @Column(name="ACTOR_TYPE",nullable=false) private ActorType actorType;
    @JdbcTypeCode(SqlTypes.BINARY) @Column(name="ACTOR_USER_ID") private UUID actorUserId;
    @Column(name="ACTOR_REFERENCE") private String actorReference;
    public void setActor(ActorType type,UUID userId,String reference) { actorType=type;
     actorUserId=userId;
     actorReference=reference;
    }
}
