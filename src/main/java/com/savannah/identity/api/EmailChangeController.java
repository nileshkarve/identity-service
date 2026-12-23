package com.savannah.identity.api;

import com.savannah.identity.service.EmailChangeService;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/users/me/email-change")
public class EmailChangeController {
    private final EmailChangeService emailChanges;

    public EmailChangeController(EmailChangeService emailChanges) {
        this.emailChanges = emailChanges;
    }

    @PostMapping("/challenges")
    @ResponseStatus(HttpStatus.ACCEPTED)
    public void request(@Valid @RequestBody Request request, Authentication authentication) {
        emailChanges.request(authentication.getName(), request.newEmail());
    }

    @PostMapping
    public ResponseEntity<Void> complete(@Valid @RequestBody Complete request, Authentication authentication) {
        boolean completed = emailChanges.complete(authentication.getName(), request.token());
        return completed ? ResponseEntity.noContent().build() : ResponseEntity.badRequest().build();
    }

    public record Request(@NotBlank @Email @Size(max = 320) String newEmail) {}
    public record Complete(@NotBlank @Size(max = 512) String token) {}
}
