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
@Entity @Table(name="APP_ACCOUNT_AUTH_METHOD") @Audited @AuditOverride(forClass=BaseEntity.class) @AuditTable(value="APP_ACCOUNT_AUTH_METHOD_AUDIT")
@Getter @NoArgsConstructor(access=AccessLevel.PROTECTED)
@ToString(onlyExplicitlyIncluded = true)
public class ApplicationAccountAuthMethod extends BaseEntity {
    @Version
    @NotAudited
    @Column(name = "VERSION", nullable = false)
    private long version;

    @JdbcTypeCode(SqlTypes.BINARY) @Column(name="APPLICATION_ACCOUNT_ID",nullable=false) private UUID applicationAccountId;
    @Column(name="METHOD_TYPE",nullable=false) private String methodType;
    @Enumerated(EnumType.STRING) @Column(name="STATUS",nullable=false) private EntityStatus status=EntityStatus.ACTIVE;
    public ApplicationAccountAuthMethod(UUID accountId,String method,EntityStatus status) {
        applicationAccountId=accountId;
         methodType=method;
        this.status=status;
    }
    public void deactivate() { status=EntityStatus.DISABLED; }
    public void activate() { status=EntityStatus.ACTIVE;
    }
}
