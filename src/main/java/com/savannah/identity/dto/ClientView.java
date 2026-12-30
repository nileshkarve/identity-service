package com.savannah.identity.dto;

import com.savannah.identity.entity.*;
import java.util.UUID;

public record ClientView(UUID id,String clientId,String clientType,String allowedScopes,String redirectUris,EntityStatus status,String clientSecret) {}
