package com.savannah.identity.api;

import com.savannah.identity.service.ApplicationAccountRegistrationService;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ApplicationAccountRegistrationController {
    private final ApplicationAccountRegistrationService registrations;

    public ApplicationAccountRegistrationController(ApplicationAccountRegistrationService registrations) {
        this.registrations = registrations;
    }

    @PostMapping(path = "/internal/v1/application-accounts", consumes = MediaType.APPLICATION_JSON_VALUE,
            produces = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<String> register(@Valid @RequestBody RegistrationRequest request,
            @RequestHeader("Idempotency-Key") String key, Authentication authentication) {
        var result = registrations.register(authentication.getName(), key,
                new ApplicationAccountRegistrationService.RegistrationRequest(request.email(), request.displayName(),
                        request.mobileNumber(), request.authMethod()));
        return ResponseEntity.status(result.status()).contentType(MediaType.APPLICATION_JSON).body(result.body());
    }

    public record RegistrationRequest(@NotBlank @Email @Size(max = 320) String email,
            @NotBlank @Size(max = 255) String displayName,
            @Pattern(regexp = "^$|^\\+[1-9][0-9]{7,14}$") String mobileNumber,
            @NotBlank @Pattern(regexp = "PASSWORD") String authMethod) {}
}
