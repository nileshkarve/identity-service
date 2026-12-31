package com.savannah.identity.dto;

import jakarta.validation.constraints.*;

public record UnlinkRequest(@NotBlank @Size(max = 2000) String issuer,@NotBlank @Size(max = 255) String subject) {}
