package com.savannah.identity.dto;

import jakarta.validation.constraints.*;

public record CreateClientRequest(@NotBlank String clientId,@NotBlank String clientType,String allowedScopes,String redirectUris) {}
