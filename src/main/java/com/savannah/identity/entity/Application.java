package com.savannah.identity.entity;
import lombok.ToString;
import jakarta.persistence.*;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;
import org.hibernate.envers.*;
@Entity @Table(name="APPLICATION") @Audited @AuditOverride(forClass=BaseEntity.class) @AuditTable(value="APPLICATION_AUDIT")
@Getter @NoArgsConstructor(access=AccessLevel.PROTECTED)
@ToString(onlyExplicitlyIncluded = true)
public class Application extends BaseEntity {
    @Version
    @NotAudited
    @Column(name = "VERSION", nullable = false)
    private long version;

    @Column(name="CODE",nullable=false) @ToString.Include private String code;
    @Column(name="NAME",nullable=false) private String name;
    @Enumerated(EnumType.STRING) @Column(name="STATUS",nullable=false) @ToString.Include private EntityStatus status=EntityStatus.ACTIVE;
    @Column(name="GOOGLE_OIDC_ENABLED",nullable=false) private boolean googleOidcEnabled;
    @Column(name="LOGIN_URL", nullable=false, length=512) private String loginUrl;
    @Column(name="ACTIVATION_URL", nullable=false, length=512) private String activationUrl;
    @Column(name="PASSWORD_RESET_URL", nullable=false, length=512) private String passwordResetUrl;
    public Application(String code,String name,String loginUrl,String activationUrl,String passwordResetUrl) { this.code=code;
     this.name=name;
     this.loginUrl=loginUrl;
     this.activationUrl=activationUrl;
     this.passwordResetUrl=passwordResetUrl;
    }
    public void update(String name,EntityStatus status,String loginUrl,String activationUrl,String passwordResetUrl) { this.name=name;
     this.status=status;
     this.loginUrl=loginUrl;
     this.activationUrl=activationUrl;
     this.passwordResetUrl=passwordResetUrl;
    }
    public void setGoogleOidcEnabled(boolean enabled) { this.googleOidcEnabled=enabled;
    }
}
