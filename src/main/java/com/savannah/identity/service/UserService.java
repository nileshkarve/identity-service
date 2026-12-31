package com.savannah.identity.service;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;

import com.savannah.identity.util.ValidationUtils;
import com.savannah.identity.constant.IdentityConstants;
import com.savannah.identity.entity.*;
import com.savannah.identity.repository.*;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

public interface UserService {
    IdentityUser getCurrentUser(UUID userId);
    List<String> listActiveAuthMethods(UUID userId, UUID accountId);
    public void bootstrapInitialAdmin();
    public IdentityUser createConsoleUser(String email,String displayName,String mobileNumber,IdentityServiceRole role);
    public void assignRole(UUID userId,IdentityServiceRole role);
    public void revokeRole(UUID userId,IdentityServiceRole role);
    public IdentityUser updateUser(UUID userId,String displayName,EntityStatus status);
    public IdentityUser getUser(UUID userId);
    public Page<IdentityUser> listUsers(Pageable pageable);
    public IdentityUser updatePreferredLanguage(String email,String language);

}
