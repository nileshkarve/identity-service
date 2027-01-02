package com.savannah.identity.dto;
import com.savannah.identity.constant.IdentityConstants;

import jakarta.validation.constraints.*;
import io.swagger.v3.oas.annotations.media.Schema;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;

@JsonIgnoreProperties(ignoreUnknown = false)
public record CreateApplicationRequest(
        @NotBlank @Pattern(regexp=IdentityConstants.APPLICATION_CODE_INPUT_REGEX) String code,
        @NotBlank @Size(max = 160) String name,
        @NotBlank @Schema(description="Application login page URL", example="https://koshbase.savannah.com/login") @Size(max = 512) String loginUrl,
        @NotBlank @Schema(description="Application account activation page URL", example="https://koshbase.savannah.com/activate") @Size(max = 512) String activationUrl,
        @NotBlank @Schema(description="Application password reset page URL", example="https://koshbase.savannah.com/reset-password") @Size(max = 512) String passwordResetUrl) {}
