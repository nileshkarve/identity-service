package com.savannah.identity.dto;

import jakarta.validation.constraints.*;

public record CompleteResetRequest(@NotBlank String token,
            @NotBlank @Size(min = 12, max = 128) String newPassword) {}
