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
@Entity @Table(name="IDENTITY_USER_ROLE") @Audited @AuditOverride(forClass=BaseEntity.class) @AuditTable(value="IDENTITY_USER_ROLE_AUDIT")
@Getter @NoArgsConstructor(access=AccessLevel.PROTECTED)
@ToString(onlyExplicitlyIncluded = true)
public class IdentityUserRole extends BaseEntity {
    @JdbcTypeCode(SqlTypes.BINARY) @Column(name="IDENTITY_USER_ID",nullable=false) private UUID identityUserId;
    @JdbcTypeCode(SqlTypes.BINARY) @Column(name="IDENTITY_ROLE_ID",nullable=false) private UUID identityRoleId;
    public IdentityUserRole(UUID userId,UUID roleId) { identityUserId=userId;
     identityRoleId=roleId;
    }
}
