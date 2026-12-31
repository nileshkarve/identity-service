package com.savannah.identity.bdd.support;
import com.savannah.identity.entity.*;
import com.savannah.identity.repository.*;
import com.savannah.identity.service.AccountLinkService;
import com.savannah.identity.service.GoogleOidcRegistrationService;
import org.springframework.stereotype.Component;
public final class GoogleFederationStepsDependencies {
    @Component("GoogleFederationStepsDependencies0") public record Group0(com.savannah.identity.bdd.support.ScenarioContext context, ApplicationRepository applications, IdentityUserRepository users, ApplicationAccountRepository accounts, ApplicationAccountAuthMethodRepository methods, ExternalIdentityRepository externalIdentities, GoogleOidcRegistrationService google) {}
    @Component("GoogleFederationStepsDependencies1") public record Group1(AccountLinkService links, RecordingJavaMailSender mail, BddFixtures fixtures) {}
}
