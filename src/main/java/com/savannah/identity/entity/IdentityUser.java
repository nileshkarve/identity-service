package com.savannah.identity.entity;
import lombok.ToString;
import com.savannah.identity.util.ValidationUtils;
import jakarta.persistence.*;
import java.time.Instant;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;
import org.hibernate.envers.*;
@Entity @Table(name="IDENTITY_USER") @Audited @AuditOverride(forClass=BaseEntity.class) @AuditTable(value="IDENTITY_USER_AUDIT")
@Getter @NoArgsConstructor(access=AccessLevel.PROTECTED)
@ToString(onlyExplicitlyIncluded = true)
public class IdentityUser extends BaseEntity {
    @Version
    @NotAudited
    @Column(name = "VERSION", nullable = false)
    private long version;

    @Column(name="EMAIL",nullable=false) private String email;
    @Column(name="MOBILE_NUMBER") private String mobileNumber;
    @Column(name="DISPLAY_NAME") private String displayName;
    @Column(name="EMAIL_VERIFIED_AT") private Instant emailVerifiedAt;
    @Column(name="MOBILE_VERIFIED_AT") private Instant mobileVerifiedAt;
    @Column(name="PREFERRED_LANGUAGE") private String preferredLanguage;
    @Enumerated(EnumType.STRING) @Column(name="STATUS",nullable=false) @ToString.Include private EntityStatus status=EntityStatus.ACTIVE;
    public IdentityUser(String email,String displayName,String mobileNumber) {
        if(!ValidationUtils.isValidEmail(email))
            throw new IllegalArgumentException("Email must be valid and contain no surrounding whitespace");
        if(mobileNumber!=null && !ValidationUtils.isValidE164Mobile(mobileNumber))
            throw new IllegalArgumentException("Mobile number must be canonical E.164");
        this.email=email;
         this.displayName=displayName;
        this.mobileNumber=mobileNumber;
    }
    public void updateProfile(String displayName,String preferredLanguage,String mobileNumber) {
        if(mobileNumber!=null && !ValidationUtils.isValidE164Mobile(mobileNumber)) throw new IllegalArgumentException("Mobile number must be canonical E.164");
        this.displayName=displayName;
         this.preferredLanguage=preferredLanguage;
        this.mobileNumber=mobileNumber;
    }
    public void verifyEmail(Instant at) { this.emailVerifiedAt=at;
    }
    public void changeEmail(String value, Instant at) {
        if(!ValidationUtils.isValidEmail(value))
            throw new IllegalArgumentException("Email must be valid and contain no surrounding whitespace");
        this.email=value;
        this.emailVerifiedAt=at;
    }
    public void changeStatus(EntityStatus value) { this.status=value;
    }
}
