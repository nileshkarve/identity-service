package com.savannah.identity.bdd.support;
import com.savannah.identity.repository.ApplicationAccountRepository;
import com.savannah.identity.repository.ApplicationOauthClientRepository;
import com.savannah.identity.repository.ApplicationRepository;
import com.savannah.identity.repository.ApplicationAccountAuthMethodRepository;
import com.savannah.identity.repository.ApplicationPasswordCredentialRepository;
import com.savannah.identity.repository.IdentityUserRepository;
import com.savannah.identity.service.AccountActivationService;
import com.savannah.identity.service.ApplicationAccountRegistrationService;
import com.savannah.identity.service.ApplicationPasswordService;
import com.savannah.identity.entity.*;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.web.servlet.client.RestTestClient;
import org.springframework.stereotype.Component;
public final class ApplicationRegistrationStepsDependencies {
    @Component("ApplicationRegistrationStepsDependencies0") public record Group0(com.savannah.identity.bdd.support.ScenarioContext context, ApplicationRepository applications, ApplicationOauthClientRepository clients, IdentityUserRepository users, ApplicationAccountRepository accounts, ApplicationAccountRegistrationService registrations, AccountActivationService activation) {}
    @Component("ApplicationRegistrationStepsDependencies1") public record Group1(ApplicationPasswordService passwords, RecordingJavaMailSender mail, ApplicationAccountAuthMethodRepository authMethods, ApplicationPasswordCredentialRepository credentials, PasswordEncoder passwordEncoder, RestTestClient client) {}
}
