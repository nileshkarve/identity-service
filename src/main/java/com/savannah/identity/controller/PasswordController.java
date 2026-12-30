package com.savannah.identity.controller;

import com.savannah.identity.dto.*;

import com.savannah.identity.service.ApplicationPasswordService;
import com.savannah.identity.security.AuthenticatedIdentityResolver;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.mail.MailException;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;
import io.swagger.v3.oas.annotations.security.SecurityRequirements;

@RestController
public class PasswordController {

    private final ApplicationPasswordService passwords;
    private final AuthenticatedIdentityResolver identities;

    public PasswordController(ApplicationPasswordService passwords, AuthenticatedIdentityResolver identities) {
        this.passwords = passwords;
        this.identities = identities;
    }

    @PostMapping("/api/v1/public/password-resets")
    @SecurityRequirements
    public ResponseEntity<Void> requestReset(@Valid @RequestBody ResetRequest request) {
        try {
            passwords.requestReset(request.email(), request.applicationCode());
        } catch (MailException failure) {
            org.slf4j.LoggerFactory.getLogger(getClass()).warn("Password reset email could not be sent", failure);
            // Keep the public response indistinguishable.
        }
        return ResponseEntity.accepted().build();
    }

    @PostMapping("/api/v1/public/password-resets/complete")
    @SecurityRequirements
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
        passwords.changePassword(identities.resolve(authentication).email(), accountId,
                request.currentPassword(), request.newPassword());
        return ResponseEntity.noContent().build();
    }



}
