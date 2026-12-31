package com.savannah.identity.bdd.support;
import com.github.tomakehurst.wiremock.WireMockServer;
import com.savannah.identity.entity.*;
import com.savannah.identity.repository.*;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.core.env.Environment;
import org.springframework.test.web.servlet.client.RestTestClient;
import org.springframework.stereotype.Component;
public final class GoogleOidcHttpFlowStepsDependencies {
    @Component("GoogleOidcHttpFlowStepsDependencies0") public record Group0(com.savannah.identity.bdd.support.ScenarioContext context, @Qualifier("googleOidcWireMock") WireMockServer googleServer, ApplicationRepository applications, ApplicationOauthClientRepository clients, IdentityUserRepository users, ApplicationAccountRepository accounts, ApplicationAccountAuthMethodRepository methods) {}
    @Component("GoogleOidcHttpFlowStepsDependencies1") public record Group1(com.savannah.identity.bdd.support.RecordingJavaMailSender mail, RestTestClient client, ExternalIdentityRepository externalIdentities, IdentityAuditEventRepository audits, org.springframework.security.crypto.password.PasswordEncoder encoder, ApplicationPasswordCredentialRepository credentials) {}
    @Component("GoogleOidcHttpFlowStepsDependencies2") public record Group2(com.savannah.identity.security.ApplicationContinuation continuations, com.savannah.identity.service.ApplicationService applicationService, Environment environment) {}
}
