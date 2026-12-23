package com.savannah.identity.api;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.savannah.identity.domain.EntityStatus;
import com.savannah.identity.domain.IdentityServiceRole;
import com.savannah.identity.domain.IdentityUser;
import com.savannah.identity.service.RoleService;
import com.savannah.identity.service.UserAuditHistoryService;
import com.savannah.identity.service.UserService;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import java.util.List;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
@RestController @RequestMapping("/api/v1/admin")
public class AdminUserController {
    private final UserService users; private final RoleService roles; private final ApiResponseFactory responses;
    private final UserAuditHistoryService history;
    public AdminUserController(UserService users,RoleService roles,ApiResponseFactory responses,UserAuditHistoryService history) {
        this.users=users; this.roles=roles; this.responses=responses; this.history=history;
    }
    @GetMapping("/users") public ApiResponse<List<UserView>> listUsers() {
        return responses.create("success.users.listed",users.listUsers().stream().map(this::view).toList());
    }
    @GetMapping("/users/{id}") public ApiResponse<UserView> getUser(@PathVariable UUID id) {
        return responses.create("success.user.read",view(users.getUser(id)));
    }
    @GetMapping("/users/{id}/history") public ApiResponse<List<UserAuditHistoryService.RevisionView>> history(@PathVariable UUID id) {
        return responses.create("success.user.history",history.findUserHistory(id));
    }
    @PostMapping("/users") public ResponseEntity<ApiResponse<UserView>> create(@Valid @RequestBody CreateUserRequest request) {
        IdentityUser user=users.createConsoleUser(request.email(),request.displayName(),request.mobileNumber(),request.role());
        return ResponseEntity.status(HttpStatus.ACCEPTED).body(responses.create("success.user.created",view(user)));
    }
    @PatchMapping("/users/{id}") public ApiResponse<UserView> update(@PathVariable UUID id,@RequestBody UpdateUserRequest request) {
        return responses.create("success.user.updated",view(users.updateUser(id,request.displayName(),request.status())));
    }
    @PatchMapping("/users/{id}/status") public ApiResponse<UserView> status(@PathVariable UUID id,@RequestBody StatusRequest request) {
        return responses.create("success.user.status",view(users.updateUser(id,null,request.status())));
    }
    @PostMapping("/users/{id}/roles/{role}") public ApiResponse<Void> assignRole(@PathVariable UUID id,@PathVariable IdentityServiceRole role) {
        users.assignRole(id,role); return responses.create("success.role.assigned",null);
    }
    @DeleteMapping("/users/{id}/roles/{role}") public ApiResponse<Void> revokeRole(@PathVariable UUID id,@PathVariable IdentityServiceRole role) {
        users.revokeRole(id,role); return responses.create("success.role.revoked",null);
    }
    @GetMapping("/roles") public ApiResponse<List<String>> roles() { return responses.create("success.roles.listed",roles.listRoles()); }
    private UserView view(IdentityUser user) { return new UserView(user.getId(),user.getEmail(),user.getDisplayName(),user.getMobileNumber(),user.getStatus()); }
    @JsonIgnoreProperties(ignoreUnknown=false)
    public record CreateUserRequest(@NotBlank @Email String email,@NotBlank String displayName,
        @Pattern(regexp="^$|^\\+[1-9][0-9]{7,14}$") String mobileNumber,IdentityServiceRole role) {}
    public record UpdateUserRequest(String displayName,EntityStatus status) {}
    public record StatusRequest(EntityStatus status) {}
    public record UserView(UUID id,String email,String displayName,String mobileNumber,EntityStatus status) {}
}
