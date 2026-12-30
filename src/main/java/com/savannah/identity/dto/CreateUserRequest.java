package com.savannah.identity.dto;

import com.savannah.identity.entity.*;
import jakarta.validation.constraints.*;
import com.fasterxml.jackson.annotation.*;

@JsonIgnoreProperties(ignoreUnknown=false)
public record CreateUserRequest(@NotBlank @Email String email,@NotBlank String displayName,
        @Pattern(regexp="^$|^\\+[1-9][0-9]{7,14}$") String mobileNumber,IdentityServiceRole role) {}
