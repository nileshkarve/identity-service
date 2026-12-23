package com.savannah.identity.api;

import com.savannah.identity.service.ApplicationPasswordService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.mail.MailException;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

@RestController
public class PasswordController {

    private final ApplicationPasswordService passwords;

    public PasswordController(ApplicationPasswordService passwords) {
        this.passwords = passwords;
    }

    @PostMapping("/api/v1/public/password-resets")
    public ResponseEntity<Void> requestReset(@Valid @RequestBody ResetRequest request) {
        try {
            passwords.requestReset(request.email(), request.applicationCode());
        } catch (MailException ignored) {
            // The transaction has rolled back. Keep the public response indistinguishable.
        }
        return ResponseEntity.accepted().build();
    }

    @PostMapping("/api/v1/public/password-resets/complete")
    public ResponseEntity<Void> completeReset(@Valid @RequestBody CompleteResetRequest request) {
        return passwords.completeReset(request.token(), request.newPassword())
                ? ResponseEntity.noContent().build()
                : ResponseEntity.status(HttpStatus.BAD_REQUEST).build();
    }

    @PutMapping("/api/v1/application-accounts/{accountId}/password")
    public ResponseEntity<Void> changePassword(
            @PathVariable java.util.UUID accountId,
            @Valid @RequestBody ChangePasswordRequest request,
            Authentication authentication) {
        passwords.changePassword(authentication.getName(), accountId,
                request.currentPassword(), request.newPassword());
        return ResponseEntity.noContent().build();
    }

    public record ResetRequest(@NotBlank @Email String email, @NotBlank String applicationCode) {
    }

    public record CompleteResetRequest(
            @NotBlank String token,
            @NotBlank @Size(min = 12, max = 128) String newPassword) {
    }

    public record ChangePasswordRequest(
            @NotBlank String currentPassword,
            @NotBlank @Size(min = 12, max = 128) String newPassword) {
    }
}
