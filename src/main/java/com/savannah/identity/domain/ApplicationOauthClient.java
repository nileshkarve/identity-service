package com.savannah.identity.domain;
import jakarta.persistence.*;
import java.util.UUID;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;
import org.hibernate.envers.*;
@Entity @Table(name="APPLICATION_OAUTH_CLIENT") @Audited @AuditOverride(forClass=BaseEntity.class) @AuditTable(value="APPLICATION_OAUTH_CLIENT_AUDIT")
@Getter @NoArgsConstructor(access=AccessLevel.PROTECTED)
public class ApplicationOauthClient extends BaseEntity {
    @JdbcTypeCode(SqlTypes.BINARY) @Column(name="APPLICATION_ID",nullable=false) private UUID applicationId;
    @Column(name="CLIENT_ID",nullable=false) private String clientId;
    @Column(name="CLIENT_TYPE",nullable=false) private String clientType;
    @Column(name="ALLOWED_SCOPES") private String allowedScopes;
    @Enumerated(EnumType.STRING) @Column(name="STATUS",nullable=false) private EntityStatus status=EntityStatus.ACTIVE;
    public ApplicationOauthClient(UUID applicationId,String clientId,String clientType,String allowedScopes) {
        this.applicationId=applicationId; this.clientId=clientId; this.clientType=clientType; this.allowedScopes=allowedScopes;
    }
    public void update(String clientType,String scopes,EntityStatus status) {
        this.clientType=clientType; this.allowedScopes=scopes; this.status=status;
    }
}