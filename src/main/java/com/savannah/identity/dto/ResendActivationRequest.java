package com.savannah.identity.dto;

import jakarta.validation.constraints.*;

public record ResendActivationRequest(@NotBlank @Email @Size(max = 320) String email,@NotBlank @Size(max = 64) String applicationCode) {}
