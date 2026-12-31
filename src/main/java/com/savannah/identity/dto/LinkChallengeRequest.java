package com.savannah.identity.dto;

import jakarta.validation.constraints.*;

public record LinkChallengeRequest(@NotBlank @Size(max = 64) String applicationCode) {}
