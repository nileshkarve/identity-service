package com.savannah.identity.service;
import com.savannah.identity.entity.*;
import com.savannah.identity.repository.*;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
@Service
public class UserService {
    private final IdentityUserRepository users;
    private final IdentityRoleRepository roles;
    private final IdentityUserRoleRepository userRoles;
    private final ApplicationRepository applications;
    private final ApplicationAccountRepository accounts;
    private final IdentityChallengeRepository challenges;
    private final ChallengeTokenService tokens;
    private final IdentityEmailService mail;
    private final SecurityAuditService audit;
     private final Clock clock;
     private final Duration tokenTtl;
    private final String adminEmail;
    private final ApplicationUrlValidator applicationUrlValidator;
    public UserService(IdentityUserRepository users, IdentityRoleRepository roles, IdentityUserRoleRepository userRoles,
                       ApplicationRepository applications, ApplicationAccountRepository accounts, IdentityChallengeRepository challenges,
                       ChallengeTokenService tokens, IdentityEmailService mail, SecurityAuditService audit, Clock clock,
                       @Value("${identity.activation.token-ttl:PT24H}") Duration tokenTtl,
                       @Value("${identity.bootstrap.admin-email:}") String adminEmail, ApplicationUrlValidator applicationUrlValidator) {
        this.users=users;
         this.roles=roles;
         this.userRoles=userRoles;
         this.applications=applications;
        this.accounts=accounts;
        this.challenges=challenges;
         this.tokens=tokens;
         this.mail=mail;
         this.audit=audit;
        this.clock=clock;
        this.tokenTtl=tokenTtl;
        this.adminEmail=adminEmail;
        this.applicationUrlValidator = applicationUrlValidator;
    }
    @Transactional public void bootstrapInitialAdmin() {
        if(adminEmail==null || adminEmail.isBlank() || !adminEmail.equals(adminEmail.trim())
                || !adminEmail.matches("^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$"))
            throw new IllegalStateException("IDENTITY_SERVICE_ADMIN_EMAIL must be set to a valid email address");
        IdentityUser user=users.findByEmail(adminEmail).orElseGet(()->users.save(new IdentityUser(adminEmail,adminEmail,null)));
        Application console=applications.findByCode(com.savannah.identity.IdentityConstants.IDENTITY_CONSOLE).orElseThrow();
        ApplicationAccount account=accounts.findByIdentityUserIdAndApplicationId(user.getId(),console.getId()).orElse(null);
        if(account==null) {
            account=accounts.save(new ApplicationAccount(user.getId(),console.getId(),Instant.now(clock)));
            issueActivation(user,account);
            audit.recordSystem(AuditEventType.USER_CREATED,AuditOutcome.SUCCESS,user.getId(),account.getId(),console.getId(),"initial-console-administrator");
        }
        assignRoleInternal(user.getId(),IdentityServiceRole.IDENTITY_SERVICE_ADMIN);
    }
    @Transactional public IdentityUser createConsoleUser(String email,String displayName,String mobileNumber,IdentityServiceRole role) {
        IdentityUser user=users.findByEmail(email).orElseGet(()->users.save(new IdentityUser(email,displayName,mobileNumber)));
        if(user.getStatus()!=EntityStatus.ACTIVE) throw new IllegalStateException("Disabled global identities cannot receive a console account");
        Application console=applications.findByCode(com.savannah.identity.IdentityConstants.IDENTITY_CONSOLE).orElseThrow();
        if(accounts.findByIdentityUserIdAndApplicationId(user.getId(),console.getId()).isPresent())
            throw new IllegalStateException("A console account already exists for this user");
        ApplicationAccount account=accounts.save(new ApplicationAccount(user.getId(),console.getId(),Instant.now(clock)));
        assignRoleInternal(user.getId(),role==null?IdentityServiceRole.IDENTITY_SERVICE_USER:role);
        issueActivation(user,account);
        audit.recordCurrent(AuditEventType.USER_CREATED,AuditOutcome.SUCCESS,account.getId(),console.getId(),"console-user-created");
        return user;
    }
    private void issueActivation(IdentityUser user,ApplicationAccount account) {
        String token=tokens.createToken();
        challenges.save(new IdentityChallenge(user.getId(),account.getId(),ChallengePurpose.ACCOUNT_ACTIVATION,
            user.getEmail(),tokens.hash(token),Instant.now(clock).plus(tokenTtl)));
        Application application = applications.findById(account.getApplicationId()).orElseThrow();
        applicationUrlValidator.validateApplicationEmailActivationUrl(application.getActivationUrl());
        mail.send(user.getEmail(),token,application.getActivationUrl());
    }
    @Transactional public void assignRole(UUID userId,IdentityServiceRole role) {
        IdentityUser user=users.findById(userId).orElseThrow(()->new IllegalArgumentException("User not found"));
        assignRoleInternal(user.getId(),role);
        audit.recordCurrent(AuditEventType.ROLE_ASSIGNED,AuditOutcome.SUCCESS,null,null,role.name());
    }
    private void assignRoleInternal(UUID userId,IdentityServiceRole role) {
        IdentityRole identityRole=roles.findByRoleCode(role.name()).orElseThrow();
        if(userRoles.findByIdentityUserIdAndIdentityRoleId(userId,identityRole.getId()).isEmpty())
            userRoles.save(new IdentityUserRole(userId,identityRole.getId()));
    }
    @Transactional public void revokeRole(UUID userId,IdentityServiceRole role) {
        IdentityRole identityRole=roles.findByRoleCode(role.name()).orElseThrow();
        IdentityUserRole mapping=userRoles.findByIdentityUserIdAndIdentityRoleId(userId,identityRole.getId())
            .orElseThrow(()->new IllegalArgumentException("Role assignment not found"));
        userRoles.delete(mapping);
        audit.recordCurrent(AuditEventType.ROLE_REVOKED,AuditOutcome.SUCCESS,null,null,role.name());
    }
    @Transactional public IdentityUser updateUser(UUID userId,String displayName,EntityStatus status) {
        IdentityUser user=users.findById(userId).orElseThrow(()->new IllegalArgumentException("User not found"));
        if(status!=null) user.changeStatus(status);
        if(displayName!=null && !displayName.isBlank()) user.updateProfile(displayName,user.getPreferredLanguage(),user.getMobileNumber());
        audit.recordCurrent(AuditEventType.USER_STATUS_CHANGED,AuditOutcome.SUCCESS,null,null,status==null?"profile-updated":status.name());
        return user;
    }
    @Transactional(readOnly=true) public IdentityUser getUser(UUID userId) {
        return users.findById(userId).orElseThrow(()->new IllegalArgumentException("User not found"));
    }
    @Transactional(readOnly=true) public List<IdentityUser> listUsers() { return users.findAll();
    }
    @Transactional public IdentityUser updatePreferredLanguage(String email,String language) {
        IdentityUser user=users.findByEmail(email).orElseThrow(()->new IllegalArgumentException("User not found"));
        user.updateProfile(user.getDisplayName(),language,user.getMobileNumber());
        return user;
    }
}
