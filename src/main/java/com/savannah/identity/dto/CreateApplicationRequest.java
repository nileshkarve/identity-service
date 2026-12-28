package com.savannah.identity.dto;

import jakarta.validation.constraints.*;

public record CreateApplicationRequest(@NotBlank @Pattern(regexp="[A-Za-z][A-Za-z0-9_]{1,63}") String code,@NotBlank String name) {}
