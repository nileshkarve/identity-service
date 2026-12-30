package com.savannah.identity.dto;

import com.savannah.identity.entity.*;
import jakarta.validation.constraints.*;

public record UpdateClientRequest(@NotBlank String clientType,String allowedScopes,String redirectUris,EntityStatus status) {}
