package com.savannah.identity.dto;

import jakarta.validation.constraints.*;

public record LoginRequest(@NotBlank @Email @Size(max = 320) String email, @NotBlank @Size(max = 64) String applicationCode, @NotBlank @Size(max = 128) String password) {}
