package com.savannah.identity.service.impl;

import com.savannah.identity.service.AccountAccessService;
import com.savannah.identity.repository.ApplicationAuthenticationSessionRepository;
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
import org.springframework.transaction.annotation.Transactional;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
public class AccountAccessServiceImpl implements AccountAccessService {
    private final IdentityUserRepository users;
    private final ApplicationRepository applications;
    private final ApplicationAccountRepository accounts;
    private final ApplicationAccountAuthMethodRepository authMethods;
    private final ApplicationPasswordCredentialRepository credentials;
    private final ApplicationOauthClientRepository clients;
    private final ApplicationAuthenticationSessionRepository sessions;

    @Override
    @Transactional
    public void revokeSessions(UUID accountId, java.time.Instant now) {
        sessions.revokeForAccount(accountId, now);
    }

    public IdentityUserRepository users() { return users; }
    public ApplicationRepository applications() { return applications; }
    public ApplicationAccountRepository accounts() { return accounts; }
    public ApplicationAccountAuthMethodRepository authMethods() { return authMethods; }
    public ApplicationPasswordCredentialRepository credentials() { return credentials; }
    public ApplicationOauthClientRepository clients() { return clients; }
    @Transactional(readOnly = true)
    public Optional<IdentityUser> findUserByEmail(String email) { return users.findByEmail(email); }
    @Transactional(readOnly = true)
    public Optional<Application> findApplicationByCode(String code) { return applications.findByCode(code); }
    @Transactional(readOnly = true)
    public Optional<ApplicationAccount> findAccount(UUID userId, UUID applicationId) {
        return accounts.findByIdentityUserIdAndApplicationId(userId, applicationId);
    }
    @Transactional
    public IdentityUser saveUser(IdentityUser user) { return users.save(user); }
    @Transactional
    public ApplicationAccount saveAccount(ApplicationAccount account) { return accounts.save(account); }
}
