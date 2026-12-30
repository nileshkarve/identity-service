package com.savannah.identity.dto;

import jakarta.validation.constraints.*;

public record EmailChangeCompleteRequest(@NotBlank @Size(max = 512) String token) {}
