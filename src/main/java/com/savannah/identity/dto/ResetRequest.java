package com.savannah.identity.dto;

import jakarta.validation.constraints.*;

public record ResetRequest(@NotBlank @Email String email, @NotBlank String applicationCode) {}
