package com.savannah.identity.entity;
import lombok.ToString;
import jakarta.persistence.*;
import java.util.UUID;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;
import org.hibernate.envers.*;
@Entity @Table(name="APPLICATION_OAUTH_CLIENT") @Audited @AuditOverride(forClass=BaseEntity.class) @AuditTable(value="APP_OAUTH_CLIENT_AUDIT")
@Getter @NoArgsConstructor(access=AccessLevel.PROTECTED)
@ToString(onlyExplicitlyIncluded = true)
public class ApplicationOauthClient extends BaseEntity {
    @Version
    @NotAudited
    @Column(name = "VERSION", nullable = false)
    private long version;

    @JdbcTypeCode(SqlTypes.BINARY) @Column(name="APPLICATION_ID",nullable=false) private UUID applicationId;
    @Column(name="CLIENT_ID",nullable=false) @ToString.Include private String clientId;
    @Enumerated(EnumType.STRING)
    @Column(name="CLIENT_TYPE",nullable=false) private OAuthClientType clientType;
    @Column(name="ALLOWED_SCOPES") private String allowedScopes;
    @Column(name="REDIRECT_URIS") private String redirectUris;
    @Enumerated(EnumType.STRING) @Column(name="STATUS",nullable=false) private EntityStatus status=EntityStatus.ACTIVE;
    public String getClientType() {
        return clientType.name();
    }

    public ApplicationOauthClient(UUID applicationId,String clientId,String clientType,String allowedScopes) {
        this.applicationId=applicationId;
         this.clientId=clientId;
         this.clientType = OAuthClientType.valueOf(clientType);
        this.allowedScopes=allowedScopes;
    }
    public ApplicationOauthClient(UUID applicationId,String clientId,String clientType,String allowedScopes,String redirectUris) {
        this(applicationId,clientId,clientType,allowedScopes);
        this.redirectUris=redirectUris;
    }
    public void update(String clientType,String scopes,EntityStatus status) {
        this.clientType = OAuthClientType.valueOf(clientType);
         this.allowedScopes=scopes;
        this.status=status;
    }
    public void update(String clientType,String scopes,String redirects,EntityStatus status) {
        update(clientType,scopes,status);
        this.redirectUris=redirects;
    }
}
