package com.savannah.identity.dto;

import jakarta.validation.constraints.*;

public record PreferredLanguageRequest(@Pattern(regexp="^(en|hi)(-[A-Za-z]{2})?$") String preferredLanguage) {}
