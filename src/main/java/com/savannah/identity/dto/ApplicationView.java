package com.savannah.identity.dto;

import com.savannah.identity.entity.*;
import java.util.UUID;

public record ApplicationView(UUID id,String code,String name,EntityStatus status,boolean googleOidcEnabled) {}
