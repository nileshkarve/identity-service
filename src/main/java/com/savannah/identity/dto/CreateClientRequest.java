package com.savannah.identity.dto;

import jakarta.validation.constraints.*;

public record CreateClientRequest(@NotBlank @Size(max = 255) String clientId,@NotBlank @Size(max = 50) String clientType,@Size(max = 2000) String allowedScopes,@Size(max = 2000) String redirectUris) {}
