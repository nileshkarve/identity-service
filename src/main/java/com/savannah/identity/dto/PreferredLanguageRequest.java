package com.savannah.identity.dto;
import com.savannah.identity.constant.IdentityConstants;

import jakarta.validation.constraints.*;

public record PreferredLanguageRequest(@Pattern(regexp=IdentityConstants.PREFERRED_LANGUAGE_REGEX) String preferredLanguage) {}
