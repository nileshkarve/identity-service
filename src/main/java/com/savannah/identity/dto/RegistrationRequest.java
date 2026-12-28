package com.savannah.identity.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

public record RegistrationRequest(
        @NotBlank @Email @Size(max = 320) String email,
        @NotBlank @Size(max = 255) String displayName,
        @Pattern(regexp = "^$|^\\+[1-9][0-9]{7,14}$") String mobileNumber,
        @NotBlank @Pattern(regexp = com.savannah.identity.IdentityConstants.PASSWORD) String authMethod) {}
