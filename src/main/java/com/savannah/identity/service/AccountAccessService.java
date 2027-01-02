package com.savannah.identity.service;

import com.savannah.identity.repository.ApplicationAccountAuthMethodRepository;
import com.savannah.identity.repository.ApplicationAccountRepository;
import com.savannah.identity.repository.ApplicationOauthClientRepository;
import com.savannah.identity.repository.ApplicationPasswordCredentialRepository;
import com.savannah.identity.repository.ApplicationRepository;
import com.savannah.identity.repository.IdentityUserRepository;
import com.savannah.identity.entity.IdentityUser;
import com.savannah.identity.entity.Application;
import com.savannah.identity.entity.ApplicationAccount;
import java.util.Optional;
import java.util.UUID;

public interface AccountAccessService {
    IdentityUserRepository users();
    ApplicationRepository applications();
    ApplicationAccountRepository accounts();
    ApplicationAccountAuthMethodRepository authMethods();
    ApplicationPasswordCredentialRepository credentials();
    ApplicationOauthClientRepository clients();
    Optional<IdentityUser> findUserByEmail(String email);
    Optional<Application> findApplicationByCode(String code);
    Optional<ApplicationAccount> findAccount(UUID userId, UUID applicationId);
    void revokeSessions(UUID accountId, java.time.Instant now);
    IdentityUser saveUser(IdentityUser user);
    ApplicationAccount saveAccount(ApplicationAccount account);
}
