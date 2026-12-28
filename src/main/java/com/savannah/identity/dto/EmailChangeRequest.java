package com.savannah.identity.dto;

import jakarta.validation.constraints.*;

public record EmailChangeRequest(@NotBlank @Email @Size(max = 320) String newEmail) {}
