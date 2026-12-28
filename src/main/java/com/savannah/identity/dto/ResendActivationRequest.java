package com.savannah.identity.dto;

import jakarta.validation.constraints.*;

public record ResendActivationRequest(@NotBlank @Email String email,@NotBlank String applicationCode) {}
