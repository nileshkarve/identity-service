package com.savannah.identity.dto;

import com.savannah.identity.entity.*;
import jakarta.validation.constraints.*;

public record UpdateClientRequest(@NotBlank @Size(max = 50) String clientType,@Size(max = 2000) String allowedScopes,@Size(max = 2000) String redirectUris,EntityStatus status) {}
