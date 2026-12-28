package com.savannah.identity.entity;
import jakarta.persistence.*;
import java.time.Instant;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;
import org.hibernate.envers.*;
@Entity @Table(name="IDENTITY_USER") @Audited @AuditOverride(forClass=BaseEntity.class) @AuditTable(value="IDENTITY_USER_AUDIT")
@Getter @NoArgsConstructor(access=AccessLevel.PROTECTED)
public class IdentityUser extends BaseEntity {
    @Column(name="EMAIL",nullable=false) private String email;
    @Column(name="MOBILE_NUMBER") private String mobileNumber;
    @Column(name="DISPLAY_NAME") private String displayName;
    @Column(name="EMAIL_VERIFIED_AT") private Instant emailVerifiedAt;
    @Column(name="MOBILE_VERIFIED_AT") private Instant mobileVerifiedAt;
    @Column(name="PREFERRED_LANGUAGE") private String preferredLanguage;
    @Enumerated(EnumType.STRING) @Column(name="STATUS",nullable=false) private EntityStatus status=EntityStatus.ACTIVE;
    public IdentityUser(String email,String displayName,String mobileNumber) {
        if(email==null || email.isBlank() || !email.equals(email.trim()) || !email.matches("^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$"))
            throw new IllegalArgumentException("Email must be valid and contain no surrounding whitespace");
        if(mobileNumber!=null && !mobileNumber.matches("^\\+[1-9][0-9]{7,14}$"))
            throw new IllegalArgumentException("Mobile number must be canonical E.164");
        this.email=email;
         this.displayName=displayName;
        this.mobileNumber=mobileNumber;
    }
    public void updateProfile(String displayName,String preferredLanguage,String mobileNumber) {
        if(mobileNumber!=null && !mobileNumber.matches("^\\+[1-9][0-9]{7,14}$")) throw new IllegalArgumentException("Mobile number must be canonical E.164");
        this.displayName=displayName;
         this.preferredLanguage=preferredLanguage;
        this.mobileNumber=mobileNumber;
    }
    public void verifyEmail(Instant at) { this.emailVerifiedAt=at;
    }
    public void changeEmail(String value, Instant at) {
        if(value==null || value.isBlank() || !value.equals(value.trim())
                || !value.matches("^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$"))
            throw new IllegalArgumentException("Email must be valid and contain no surrounding whitespace");
        this.email=value;
        this.emailVerifiedAt=at;
    }
    public void changeStatus(EntityStatus value) { this.status=value;
    }
}
