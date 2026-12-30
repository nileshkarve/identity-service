package com.savannah.identity.dto;

import jakarta.validation.constraints.*;

public record LinkChallengeRequest(@NotBlank String applicationCode) {}
