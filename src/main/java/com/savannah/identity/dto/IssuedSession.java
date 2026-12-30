package com.savannah.identity.dto;

import java.time.Instant;

public record IssuedSession(Instant expiresAt) {}
