package com.savannah.identity.dto;
import com.savannah.identity.constant.IdentityConstants;

import jakarta.validation.constraints.*;

public record ChangePasswordRequest(@NotBlank @Size(max = 128) String currentPassword,
            @NotBlank @Size(min = IdentityConstants.MIN_PASSWORD_LENGTH, max = IdentityConstants.MAX_PASSWORD_LENGTH) String newPassword) {}
