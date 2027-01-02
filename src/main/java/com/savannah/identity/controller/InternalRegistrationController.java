package com.savannah.identity.controller;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.constraints.*;
import lombok.RequiredArgsConstructor;
import com.savannah.identity.constant.IdentityConstants;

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
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.headers.Header;
import io.swagger.v3.oas.annotations.media.Schema;

@Tag(name = "Internal BFF Registration", description = "Manage internal bff registration")
@RestController
@RequiredArgsConstructor
public class InternalRegistrationController {
    private final ApplicationAccountRegistrationService registrations;
    private final AuthenticatedIdentityResolver identities;

    

    @PostMapping(path = "/internal/v1/application-accounts", consumes = MediaType.APPLICATION_JSON_VALUE,
            produces = MediaType.APPLICATION_JSON_VALUE)
    @Operation(summary = "Register a password account for the authenticated BFF application", description = "Registers or replays a password account activation request.")
    @ApiResponses({
        @ApiResponse(responseCode = "202", description = "Registration accepted with delivery pending or original receipt replayed", content = @Content(mediaType = MediaType.APPLICATION_JSON_VALUE, schema = @Schema(implementation = com.savannah.identity.service.ApplicationAccountRegistrationService.RegistrationReceipt.class))),
        @ApiResponse(responseCode = "400", description = "Invalid registration request", content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE, schema = @Schema(implementation = org.springframework.http.ProblemDetail.class))),
        @ApiResponse(responseCode = "409", description = "Account or idempotency conflict", content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE, schema = @Schema(implementation = org.springframework.http.ProblemDetail.class))),
        @ApiResponse(responseCode = "429", description = "Activation cooldown",
                headers = @Header(name = "Retry-After", schema = @Schema(type = "integer")), content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE, schema = @Schema(implementation = org.springframework.http.ProblemDetail.class))),
        @ApiResponse(responseCode = "422", description = "Application activation URL is invalid", content = @Content(mediaType = MediaType.APPLICATION_PROBLEM_JSON_VALUE, schema = @Schema(implementation = org.springframework.http.ProblemDetail.class)))
    })
    @SecurityRequirement(name = "BffClientOAuth")
    public ResponseEntity<String> register(@Valid @RequestBody RegistrationRequest request,
            @RequestHeader(IdentityConstants.HEADER_IDEMPOTENCY_KEY) @NotBlank @Size(max = 255) String key, Authentication authentication) {
        var result = registrations.register(identities.authenticatedClientId(authentication), key, request);
        return ResponseEntity.status(result.status()).contentType(MediaType.APPLICATION_JSON).body(result.body());
    }

}
