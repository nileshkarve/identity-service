package com.savannah.identity.dto;
import jakarta.validation.constraints.*;

import com.savannah.identity.entity.*;

public record UpdateUserRequest(@Size(max = 160) String displayName,EntityStatus status) {}
