package com.savannah.identity.dto;

import com.savannah.identity.entity.*;
import java.util.UUID;

public record UserView(UUID id,String email,String displayName,String mobileNumber,EntityStatus status) {}
