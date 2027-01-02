package com.savannah.identity.bdd.support;
import com.savannah.identity.entity.*;
import com.savannah.identity.repository.*;
import com.savannah.identity.service.*;
import io.cucumber.java.en.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.web.servlet.client.RestTestClient;
import org.springframework.stereotype.Component;
public final class TrackAEdgeStepsDependencies {
    @Component("TrackAEdgeStepsDependencies0") public record Group0(ScenarioContext context, ApplicationRepository apps, ApplicationOauthClientRepository clients, IdentityUserRepository users, ApplicationAccountRepository accounts, ApplicationAccountAuthMethodRepository methods, ApplicationPasswordCredentialRepository credentials) {}
    @Component("TrackAEdgeStepsDependencies1") public record Group1(IdentityChallengeRepository challenges, ExternalIdentityRepository external, IdentityAuditEventRepository audits, RecordingJavaMailSender mail, RestTestClient http, JdbcTemplate jdbc) {}
    @Component("TrackAEdgeStepsDependencies2") public record Group2(PasswordEncoder encoder, GoogleOidcRegistrationService google, ChallengeTokenService tokens) {}
}
