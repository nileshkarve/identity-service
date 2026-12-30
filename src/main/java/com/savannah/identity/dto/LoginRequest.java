package com.savannah.identity.dto;

import jakarta.validation.constraints.*;

public record LoginRequest(@NotBlank @Email String email, @NotBlank String applicationCode, @NotBlank String password) {}
