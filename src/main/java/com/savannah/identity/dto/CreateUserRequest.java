package com.savannah.identity.dto;
import com.savannah.identity.constant.IdentityConstants;

import com.savannah.identity.entity.*;
import jakarta.validation.constraints.*;
import com.fasterxml.jackson.annotation.*;

@JsonIgnoreProperties(ignoreUnknown=false)
public record CreateUserRequest(@NotBlank @Email @Size(max = 320) String email,@NotBlank @Size(max = 160) String displayName,
        @Pattern(regexp=IdentityConstants.OPTIONAL_E164_MOBILE_REGEX) String mobileNumber,IdentityServiceRole role) {}
