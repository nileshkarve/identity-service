package com.savannah.identity.dto;

import com.savannah.identity.entity.*;
import jakarta.validation.constraints.*;

public record UpdateApplicationRequest(@NotBlank String name,EntityStatus status,Boolean googleOidcEnabled) {}
