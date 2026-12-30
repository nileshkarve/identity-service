package com.savannah.identity.dto;

import jakarta.validation.constraints.*;

public record ActivationRequest(@NotBlank String token,@NotBlank @Size(min=12,max=128) String newPassword) {}
