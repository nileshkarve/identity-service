package com.savannah.identity.controller;

import com.savannah.identity.dto.*;

import com.savannah.identity.service.ApplicationAccountRegistrationService;
import com.savannah.identity.security.AuthenticatedIdentityResolver;
import com.savannah.identity.dto.RegistrationRequest;
import jakarta.validation.Valid;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;

@RestController
public class InternalRegistrationController {
    private final ApplicationAccountRegistrationService registrations;
    private final AuthenticatedIdentityResolver identities;

    public InternalRegistrationController(ApplicationAccountRegistrationService registrations,
            AuthenticatedIdentityResolver identities) {
        this.registrations = registrations;
        this.identities = identities;
    }

    @PostMapping(path = "/internal/v1/application-accounts", consumes = MediaType.APPLICATION_JSON_VALUE,
            produces = MediaType.APPLICATION_JSON_VALUE)
    @SecurityRequirement(name = "BffClientOAuth")
    public ResponseEntity<String> register(@Valid @RequestBody RegistrationRequest request,
            @RequestHeader("Idempotency-Key") String key, Authentication authentication) {
        var result = registrations.register(identities.authenticatedClientId(authentication), key, request);
        return ResponseEntity.status(result.status()).contentType(MediaType.APPLICATION_JSON).body(result.body());
    }

}
