package com.savannah.identity.service.impl;
import com.savannah.identity.repository.ApplicationAuthenticationSessionRepository;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;

import com.savannah.identity.config.IdentityProperties;
import com.savannah.identity.service.AccountAccessService;
import com.savannah.identity.service.ChallengeService;
import com.savannah.identity.service.IdentityEmailService;
import com.savannah.identity.service.RoleService;
import com.savannah.identity.service.SecurityAuditService;
import com.savannah.identity.service.UserService;
import com.savannah.identity.util.ValidationUtils;
import com.savannah.identity.constant.IdentityConstants;
import com.savannah.identity.entity.Application;
import com.savannah.identity.entity.ApplicationAccount;
import com.savannah.identity.entity.ApplicationAccountStatus;
import com.savannah.identity.entity.AuditEventType;
import com.savannah.identity.entity.AuditOutcome;
import com.savannah.identity.entity.ChallengePurpose;
import com.savannah.identity.entity.EntityStatus;
import com.savannah.identity.entity.IdentityChallenge;
import com.savannah.identity.entity.IdentityServiceRole;
import com.savannah.identity.entity.IdentityUser;
import org.springframework.security.access.AccessDeniedException;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
@Service
public class UserServiceImpl implements UserService {
    private final ApplicationAuthenticationSessionRepository sessions;
    private final ChallengeService challengeService;
    private final AccountAccessService access;
    private final RoleService roleService;
    private final IdentityEmailService mail;
    private final SecurityAuditService audit;
     private final Duration tokenTtl;
    private final String adminEmail;
    public UserServiceImpl(RoleService roleService, IdentityEmailService mail, SecurityAuditService audit, IdentityProperties properties, AccountAccessService access, ChallengeService challengeService,
            ApplicationAuthenticationSessionRepository sessions) {
        this.sessions = sessions;
        this.access = access;
        this.challengeService = challengeService;
        this.roleService=roleService;
         this.mail=mail;
         this.audit=audit;
        this.tokenTtl = properties.activation().tokenTtl();
        this.adminEmail = properties.bootstrap().adminEmail();
    }
    @Transactional public void bootstrapInitialAdmin() {
        if(!ValidationUtils.isValidEmail(adminEmail))
            throw new IllegalStateException("IDENTITY_SERVICE_ADMIN_EMAIL must be set to a valid email address");
        IdentityUser user=access.findUserByEmail(adminEmail).orElseGet(()->access.saveUser(new IdentityUser(adminEmail,adminEmail,null)));
        Application console=access.findApplicationByCode(IdentityConstants.IDENTITY_CONSOLE).orElseThrow();
        ApplicationAccount account=access.findAccount(user.getId(),console.getId()).orElse(null);
        if(account==null) {
            account=access.saveAccount(new ApplicationAccount(user.getId(),console.getId(),Instant.now(challengeService.clock())));
            issueActivation(user,account);
            audit.recordSystem(AuditEventType.USER_CREATED,AuditOutcome.SUCCESS,user.getId(),account.getId(),console.getId(),"initial-console-administrator");
        }
        roleService.assignRoleInternal(user.getId(),IdentityServiceRole.IDENTITY_SERVICE_ADMIN);
    }
    @Transactional public IdentityUser createConsoleUser(String email,String displayName,String mobileNumber,IdentityServiceRole role) {
        IdentityUser user=access.findUserByEmail(email).orElseGet(()->access.saveUser(new IdentityUser(email,displayName,mobileNumber)));
        if(user.getStatus()!=EntityStatus.ACTIVE) throw new IllegalStateException("Disabled global identities cannot receive a console account");
        Application console=access.findApplicationByCode(IdentityConstants.IDENTITY_CONSOLE).orElseThrow();
        if(access.findAccount(user.getId(),console.getId()).isPresent())
            throw new IllegalStateException("A console account already exists for this user");
        ApplicationAccount account=access.saveAccount(new ApplicationAccount(user.getId(),console.getId(),Instant.now(challengeService.clock())));
        roleService.assignRoleInternal(user.getId(),role==null?IdentityServiceRole.IDENTITY_SERVICE_USER:role);
        issueActivation(user,account);
        audit.recordCurrent(AuditEventType.USER_CREATED,AuditOutcome.SUCCESS,account.getId(),console.getId(),"console-user-created");
        return user;
    }
    private void issueActivation(IdentityUser user,ApplicationAccount account) {
        String token=challengeService.tokens().createToken();
        challengeService.repository().save(new IdentityChallenge(user.getId(),account.getId(),ChallengePurpose.ACCOUNT_ACTIVATION,
            user.getEmail(),challengeService.tokens().hash(token),Instant.now(challengeService.clock()).plus(tokenTtl)));
        Application application = access.applications().findById(account.getApplicationId()).orElseThrow();
        mail.send(user.getEmail(),token,application.getActivationUrl());
    }
    @Transactional public void assignRole(UUID userId,IdentityServiceRole role) {
        IdentityUser user=access.users().findById(userId).orElseThrow(()->new IllegalArgumentException("User not found"));
        roleService.assignRoleInternal(user.getId(),role);
        audit.recordCurrent(AuditEventType.ROLE_ASSIGNED,AuditOutcome.SUCCESS,null,null,role.name());
    }
    @Transactional public void revokeRole(UUID userId,IdentityServiceRole role) {
        roleService.revokeRoleInternal(userId, role);
        audit.recordCurrent(AuditEventType.ROLE_REVOKED,AuditOutcome.SUCCESS,null,null,role.name());
    }
    @Transactional public IdentityUser updateUser(UUID userId,String displayName,EntityStatus status) {
        IdentityUser user=access.users().findById(userId).orElseThrow(()->new IllegalArgumentException("User not found"));
        if (status != null && status != EntityStatus.ACTIVE) {
            sessions.revokeForIdentity(userId, null, challengeService.clock().instant());
        }
        if (status != null) user.changeStatus(status);
        if(displayName!=null && !displayName.isBlank()) user.updateProfile(displayName,user.getPreferredLanguage(),user.getMobileNumber());
        audit.recordCurrent(AuditEventType.USER_STATUS_CHANGED,AuditOutcome.SUCCESS,null,null,status==null?"profile-updated":status.name());
        return user;
    }
    @Transactional(readOnly=true) public IdentityUser getUser(UUID userId) {
        return access.users().findById(userId).orElseThrow(()->new IllegalArgumentException("User not found"));
    }
    @Transactional(readOnly = true)
    public IdentityUser getCurrentUser(UUID userId) {
        return access.users().findById(userId).orElseThrow();
    }
    @Transactional(readOnly = true)
    public List<String> listActiveAuthMethods(UUID userId, UUID accountId) {
        IdentityUser user = access.users().findById(userId).filter(value -> value.getStatus() == EntityStatus.ACTIVE)
                .orElseThrow(() -> new AccessDeniedException("Active identity required"));
        ApplicationAccount account = access.accounts().findById(accountId)
                .filter(value -> value.getIdentityUserId().equals(user.getId()))
                .filter(value -> value.getStatus() == ApplicationAccountStatus.ACTIVE)
                .orElseThrow(() -> new AccessDeniedException("Active application account required"));
        return access.authMethods().findMethodTypesByApplicationAccountIdAndStatus(account.getId(), EntityStatus.ACTIVE)
                .stream().sorted().toList();
    }
    @Transactional(readOnly=true) public Page<IdentityUser> listUsers(Pageable pageable) { return access.users().findAll(pageable);
    }
    @Transactional public IdentityUser updatePreferredLanguage(String email,String language) {
        IdentityUser user=access.findUserByEmail(email).orElseThrow(()->new IllegalArgumentException("User not found"));
        user.updateProfile(user.getDisplayName(),language,user.getMobileNumber());
        return user;
    }
}
