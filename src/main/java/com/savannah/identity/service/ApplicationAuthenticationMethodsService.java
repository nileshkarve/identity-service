package com.savannah.identity.service;

import com.savannah.identity.domain.*;
import com.savannah.identity.repository.*;
import java.util.List;
import java.util.UUID;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class ApplicationAuthenticationMethodsService {
    private final IdentityUserRepository users;
    private final ApplicationAccountRepository accounts;
    private final ApplicationAccountAuthMethodRepository methods;
    public ApplicationAuthenticationMethodsService(IdentityUserRepository users,ApplicationAccountRepository accounts,
            ApplicationAccountAuthMethodRepository methods) {
        this.users=users; this.accounts=accounts; this.methods=methods;
    }
    @Transactional(readOnly=true)
    public List<String> enabledMethods(String authenticatedEmail, UUID accountId) {
        IdentityUser user=users.findByEmailIgnoreCase(authenticatedEmail).filter(v->v.getStatus()==EntityStatus.ACTIVE)
                .orElseThrow(()->new AccessDeniedException("Active identity required"));
        ApplicationAccount account=accounts.findById(accountId)
                .filter(v->v.getIdentityUserId().equals(user.getId()))
                .filter(v->v.getStatus()==ApplicationAccountStatus.ACTIVE)
                .orElseThrow(()->new AccessDeniedException("Active application account required"));
        return methods.findAll().stream().filter(m->m.getApplicationAccountId().equals(account.getId()))
                .filter(m->m.getStatus()==EntityStatus.ACTIVE).map(ApplicationAccountAuthMethod::getMethodType).sorted().toList();
    }
}
