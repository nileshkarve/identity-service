package com.savannah.identity.dto;

import com.savannah.identity.entity.*;
import java.util.UUID;
import io.swagger.v3.oas.annotations.media.Schema;

public record ApplicationView(UUID id,String code,String name,EntityStatus status,boolean googleOidcEnabled,
        @Schema(description="Application login page URL", example="https://koshbase.savannah.com/login") String loginUrl,
        @Schema(description="Application account activation page URL", example="https://koshbase.savannah.com/activate") String activationUrl,
        @Schema(description="Application password reset page URL", example="https://koshbase.savannah.com/reset-password") String passwordResetUrl) {}
