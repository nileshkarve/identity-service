package com.savannah.identity.controller;
import lombok.RequiredArgsConstructor;
import com.savannah.identity.dto.*;
import com.savannah.identity.entity.IdentityUser;
import com.savannah.identity.service.UserService;
import com.savannah.identity.security.AuthenticatedIdentityResolver;
import jakarta.validation.Valid;
import java.util.UUID;
import java.util.List;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;
@RestController
@RequiredArgsConstructor
public class CurrentUserController {
     private final UserService userService;
    private final ApiResponseFactory responses;
    private final AuthenticatedIdentityResolver identities;
    
    @GetMapping("/api/v1/users/me")
    public ApiResponse<ProfileView> me(Authentication authentication) {
        return responses.create("success.profile.read",view(userService.getCurrentUser(identities.resolve(authentication).userId())));
    }
    @PatchMapping("/api/v1/users/me")
    public ApiResponse<ProfileView> update(Authentication authentication,@Valid @RequestBody PreferredLanguageRequest request) {
        return responses.create("success.profile.updated",view(userService.updatePreferredLanguage(
                identities.resolve(authentication).email(), request.preferredLanguage())));
    }
    @GetMapping("/api/v1/application-accounts/{accountId}/authentication-methods")
    public List<String> methods(@PathVariable UUID accountId, Authentication authentication) {
        return userService.listActiveAuthMethods(identities.resolve(authentication).userId(), accountId);
    }
    private ProfileView view(IdentityUser user) { return new ProfileView(user.getId(),user.getEmail(),user.getDisplayName(),user.getPreferredLanguage());
    }
}
