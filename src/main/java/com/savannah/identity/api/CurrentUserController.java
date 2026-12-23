package com.savannah.identity.api;
import com.savannah.identity.domain.IdentityUser;
import com.savannah.identity.repository.IdentityUserRepository;
import com.savannah.identity.service.UserService;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Pattern;
import java.util.UUID;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;
@RestController
@RequestMapping("/api/v1/users/me")
public class CurrentUserController {
    private final IdentityUserRepository users; private final UserService userService; private final ApiResponseFactory responses;
    public CurrentUserController(IdentityUserRepository users,UserService userService,ApiResponseFactory responses) {
        this.users=users; this.userService=userService; this.responses=responses;
    }
    @GetMapping
    public ApiResponse<ProfileView> me(Authentication authentication) {
        return responses.create("success.profile.read",view(users.findByEmailIgnoreCase(authentication.getName()).orElseThrow()));
    }
    @PatchMapping
    public ApiResponse<ProfileView> update(Authentication authentication,@Valid @RequestBody PreferredLanguageRequest request) {
        return responses.create("success.profile.updated",view(userService.updatePreferredLanguage(authentication.getName(),request.preferredLanguage())));
    }
    private ProfileView view(IdentityUser user) { return new ProfileView(user.getId(),user.getEmail(),user.getDisplayName(),user.getPreferredLanguage()); }
    public record PreferredLanguageRequest(@Pattern(regexp="^(en|hi)(-[A-Za-z]{2})?$") String preferredLanguage) {}
    public record ProfileView(UUID id,String email,String displayName,String preferredLanguage) {}
}