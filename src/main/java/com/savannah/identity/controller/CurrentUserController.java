package com.savannah.identity.controller;
import com.savannah.identity.dto.*;
import com.savannah.identity.entity.IdentityUser;
import com.savannah.identity.entity.ApplicationAccount;
import com.savannah.identity.entity.ApplicationAccountAuthMethod;
import com.savannah.identity.entity.ApplicationAccountStatus;
import com.savannah.identity.entity.EntityStatus;
import com.savannah.identity.repository.IdentityUserRepository;
import com.savannah.identity.repository.ApplicationAccountRepository;
import com.savannah.identity.repository.ApplicationAccountAuthMethodRepository;
import com.savannah.identity.service.UserService;
import com.savannah.identity.security.AuthenticatedIdentityResolver;
import jakarta.validation.Valid;
import java.util.UUID;
import java.util.List;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.Authentication;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;
@RestController
public class CurrentUserController {
    private final IdentityUserRepository users;
     private final UserService userService;
    private final ApiResponseFactory responses;
    private final ApplicationAccountRepository accounts;
    private final ApplicationAccountAuthMethodRepository authMethods;
    private final AuthenticatedIdentityResolver identities;
    public CurrentUserController(IdentityUserRepository users, UserService userService, ApiResponseFactory responses,
            ApplicationAccountRepository accounts, ApplicationAccountAuthMethodRepository authMethods,
            AuthenticatedIdentityResolver identities) {
        this.users=users;
         this.userService=userService;
        this.responses=responses;
        this.accounts=accounts;
        this.authMethods=authMethods;
        this.identities=identities;
    }
    @GetMapping("/api/v1/users/me")
    public ApiResponse<ProfileView> me(Authentication authentication) {
        return responses.create("success.profile.read",view(users.findById(identities.resolve(authentication).userId()).orElseThrow()));
    }
    @PatchMapping("/api/v1/users/me")
    public ApiResponse<ProfileView> update(Authentication authentication,@Valid @RequestBody PreferredLanguageRequest request) {
        return responses.create("success.profile.updated",view(userService.updatePreferredLanguage(
                identities.resolve(authentication).email(), request.preferredLanguage())));
    }
    @Transactional(readOnly = true)
    @GetMapping("/api/v1/application-accounts/{accountId}/authentication-methods")
    public List<String> methods(@PathVariable UUID accountId, Authentication authentication) {
        IdentityUser user = users.findById(identities.resolve(authentication).userId())
                .filter(value -> value.getStatus() == EntityStatus.ACTIVE)
                .orElseThrow(() -> new AccessDeniedException("Active identity required"));
        ApplicationAccount account = accounts.findById(accountId)
                .filter(value -> value.getIdentityUserId().equals(user.getId()))
                .filter(value -> value.getStatus() == ApplicationAccountStatus.ACTIVE)
                .orElseThrow(() -> new AccessDeniedException("Active application account required"));
        return authMethods.findMethodTypesByApplicationAccountIdAndStatus(account.getId(), EntityStatus.ACTIVE)
                .stream().sorted().toList();
    }
    private ProfileView view(IdentityUser user) { return new ProfileView(user.getId(),user.getEmail(),user.getDisplayName(),user.getPreferredLanguage());
    }
}
