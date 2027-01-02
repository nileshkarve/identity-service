package com.savannah.identity.dto;
import com.savannah.identity.constant.IdentityConstants;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

public record RegistrationRequest(
        @NotBlank @Email @Size(max = 320) String email,
        @NotBlank @Size(max = 160) String displayName,
        @Pattern(regexp = IdentityConstants.OPTIONAL_E164_MOBILE_REGEX) String mobileNumber,
        @NotBlank @Pattern(regexp = IdentityConstants.PASSWORD) String authMethod) {}
