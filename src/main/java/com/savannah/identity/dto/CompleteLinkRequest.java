package com.savannah.identity.dto;

import jakarta.validation.constraints.*;

public record CompleteLinkRequest(@NotBlank @Size(max = 512) String challengeToken,@NotBlank @Size(max=10000) String googleIdToken) {}
