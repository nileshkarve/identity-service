package com.savannah.identity.bdd.support;
import com.savannah.identity.repository.ApplicationAccountAuthMethodRepository;
import com.savannah.identity.repository.ApplicationAccountRepository;
import com.savannah.identity.repository.ApplicationPasswordCredentialRepository;
import com.savannah.identity.repository.ApplicationRepository;
import com.savannah.identity.repository.ApplicationOauthClientRepository;
import com.savannah.identity.repository.IdentityRoleRepository;
import com.savannah.identity.repository.IdentityUserRepository;
import com.savannah.identity.repository.IdentityUserRoleRepository;
import com.savannah.identity.service.AuthSessionService;
import com.savannah.identity.service.ApplicationService;
import jakarta.persistence.EntityManager;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.test.web.servlet.client.RestTestClient;
import org.springframework.stereotype.Component;
public final class OAuthTokenClaimsStepsDependencies {
    @Component("OAuthTokenClaimsStepsDependencies0") public record Group0(com.savannah.identity.bdd.support.ScenarioContext context, RestTestClient client, ApplicationRepository applications, ApplicationAccountRepository accounts, ApplicationAccountAuthMethodRepository authMethods, ApplicationPasswordCredentialRepository credentials, IdentityUserRepository users) {}
    @Component("OAuthTokenClaimsStepsDependencies1") public record Group1(IdentityRoleRepository roles, IdentityUserRoleRepository userRoles, ApplicationService applicationService, ApplicationOauthClientRepository oauthClients, RegisteredClientRepository registeredClients, EntityManager entityManager) {}
    @Component("OAuthTokenClaimsStepsDependencies2") public record Group2(PasswordEncoder passwordEncoder, AuthSessionService sessions, BddFixtures fixtures) {}
}
