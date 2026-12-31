package com.savannah.identity.dto;
import com.savannah.identity.constant.IdentityConstants;

import jakarta.validation.constraints.*;

public record CompleteResetRequest(@NotBlank @Size(max = 512) String token,
            @NotBlank @Size(min = IdentityConstants.MIN_PASSWORD_LENGTH, max = IdentityConstants.MAX_PASSWORD_LENGTH) String newPassword) {}
