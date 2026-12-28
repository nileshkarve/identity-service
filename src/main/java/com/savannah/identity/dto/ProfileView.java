package com.savannah.identity.dto;

import java.util.UUID;

public record ProfileView(UUID id,String email,String displayName,String preferredLanguage) {}
