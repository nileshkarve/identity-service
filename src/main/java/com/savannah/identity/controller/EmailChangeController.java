package com.savannah.identity.controller;

import com.savannah.identity.dto.EmailChangeCompleteRequest;
import com.savannah.identity.dto.EmailChangeRequest;
import com.savannah.identity.service.EmailChangeService;
import com.savannah.identity.security.AuthenticatedIdentityResolver;
import jakarta.validation.Valid;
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
    private final AuthenticatedIdentityResolver identities;

    public EmailChangeController(EmailChangeService emailChanges, AuthenticatedIdentityResolver identities) {
        this.emailChanges = emailChanges;
        this.identities = identities;
    }

    @PostMapping("/challenges")
    @ResponseStatus(HttpStatus.ACCEPTED)
    public void request(@Valid @RequestBody EmailChangeRequest request, Authentication authentication) {
        emailChanges.request(identities.resolve(authentication).email(), request.newEmail());
    }

    @PostMapping
    public ResponseEntity<Void> complete(@Valid @RequestBody EmailChangeCompleteRequest request,
            Authentication authentication) {
        boolean completed = emailChanges.complete(identities.resolve(authentication).email(), request.token());
        return completed ? ResponseEntity.noContent().build() : ResponseEntity.badRequest().build();
    }
}
