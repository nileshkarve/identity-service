package com.savannah.identity.dto;

import jakarta.validation.constraints.*;

public record UnlinkRequest(@NotBlank String issuer,@NotBlank String subject) {}
