package com.savannah.identity.dto;

import com.savannah.identity.entity.*;

public record UpdateUserRequest(String displayName,EntityStatus status) {}
