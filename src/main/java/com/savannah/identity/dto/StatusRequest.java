package com.savannah.identity.dto;
import jakarta.validation.constraints.*;

import com.savannah.identity.entity.*;

public record StatusRequest(@NotNull EntityStatus status) {}
