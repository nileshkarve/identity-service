package com.savannah.identity.entity;
import lombok.ToString;
import jakarta.persistence.*;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;
import org.hibernate.envers.*;
@Entity @Table(name="IDENTITY_ROLE") @Audited @AuditOverride(forClass=BaseEntity.class) @AuditTable(value="IDENTITY_ROLE_AUDIT")
@Getter @NoArgsConstructor(access=AccessLevel.PROTECTED)
@ToString(onlyExplicitlyIncluded = true)
public class IdentityRole extends BaseEntity {
    @Column(name="ROLE_CODE",nullable=false) @ToString.Include private String roleCode;
    @Column(name="DESCRIPTION") private String description;
    public IdentityRole(IdentityServiceRole role) {
        this.roleCode=role.name();
        this.description=role==IdentityServiceRole.IDENTITY_SERVICE_ADMIN?"Manage users, roles, applications and OAuth clients":"Manage applications and OAuth clients";
    }
}
