package com.savannah.identity.entity;
import jakarta.persistence.*;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;
import org.hibernate.envers.*;
@Entity @Table(name="APPLICATION") @Audited @AuditOverride(forClass=BaseEntity.class) @AuditTable(value="APPLICATION_AUDIT")
@Getter @NoArgsConstructor(access=AccessLevel.PROTECTED)
public class Application extends BaseEntity {
    @Column(name="CODE",nullable=false) private String code;
    @Column(name="NAME",nullable=false) private String name;
    @Enumerated(EnumType.STRING) @Column(name="STATUS",nullable=false) private EntityStatus status=EntityStatus.ACTIVE;
    @Column(name="GOOGLE_OIDC_ENABLED",nullable=false) private boolean googleOidcEnabled;
    public Application(String code,String name) { this.code=code;
     this.name=name;
    }
    public void update(String name,EntityStatus status) { this.name=name;
     this.status=status;
    }
    public void setGoogleOidcEnabled(boolean enabled) { this.googleOidcEnabled=enabled;
    }
}
