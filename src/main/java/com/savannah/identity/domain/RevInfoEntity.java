package com.savannah.identity.domain;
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
public class RevInfoEntity {
    @Id @GeneratedValue(strategy=GenerationType.IDENTITY) @RevisionNumber @Column(name="REV")
    private Long revision;
    @RevisionTimestamp @Column(name="REVTSTMP",nullable=false) private Long revisionTimestamp;
    @Column(name="ACTOR_TYPE",nullable=false) private String actorType;
    @JdbcTypeCode(SqlTypes.BINARY) @Column(name="ACTOR_USER_ID") private UUID actorUserId;
    @Column(name="ACTOR_REFERENCE") private String actorReference;
    public void setActor(String type,UUID userId,String reference) { actorType=type; actorUserId=userId; actorReference=reference; }
}