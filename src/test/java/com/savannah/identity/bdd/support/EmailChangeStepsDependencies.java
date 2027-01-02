package com.savannah.identity.bdd.support;
import com.savannah.identity.entity.*;
import com.savannah.identity.repository.*;
import com.savannah.identity.service.EmailChangeService;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.web.servlet.client.RestTestClient;
import org.springframework.stereotype.Component;
public final class EmailChangeStepsDependencies {
    @Component("EmailChangeStepsDependencies0") public record Group0(com.savannah.identity.bdd.support.ScenarioContext context, IdentityUserRepository users, ApplicationRepository applications, ApplicationAccountRepository accounts, ApplicationAccountAuthMethodRepository authMethods, ApplicationPasswordCredentialRepository credentials, PasswordEncoder passwordEncoder) {}
    @Component("EmailChangeStepsDependencies1") public record Group1(RecordingJavaMailSender mail, RestTestClient client, EmailChangeService emailChanges) {}
}
