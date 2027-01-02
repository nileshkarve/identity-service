package com.savannah.identity.bdd;
import lombok.RequiredArgsConstructor;

import static org.assertj.core.api.Assertions.assertThat;

import com.savannah.identity.entity.Application;
import com.savannah.identity.entity.ApplicationAccount;
import com.savannah.identity.entity.ApplicationAccountAuthMethod;
import com.savannah.identity.entity.ApplicationAccountStatus;
import com.savannah.identity.entity.ApplicationPasswordCredential;
import com.savannah.identity.entity.EntityStatus;
import com.savannah.identity.entity.IdentityUser;
import com.savannah.identity.repository.ApplicationAccountAuthMethodRepository;
import com.savannah.identity.repository.ApplicationAccountRepository;
import com.savannah.identity.repository.ApplicationPasswordCredentialRepository;
import com.savannah.identity.repository.ApplicationRepository;
import com.savannah.identity.repository.IdentityUserRepository;
import com.savannah.identity.service.AuthSessionService;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.time.Instant;
import java.util.UUID;
import org.springframework.security.crypto.password.PasswordEncoder;

@RequiredArgsConstructor
public class ApplicationAuthenticationSessionSteps {
    private final IdentityUserRepository users;
    private final ApplicationRepository applications;
    private final ApplicationAccountRepository accounts;
    private final ApplicationAccountAuthMethodRepository methods;
    private final ApplicationPasswordCredentialRepository credentials;
    private final AuthSessionService sessions;
    private final PasswordEncoder encoder;



    @Given("the user has active Savannah and Personal password accounts")
    public void createAccounts() {
        String suffix=UUID.randomUUID().toString().replace("-","").substring(0,12).toUpperCase();
        scenario().email="session-"+suffix.toLowerCase()+"@identity.test";
        scenario().savannahCode="SAVANNAH_"+suffix;
        scenario().personalCode="PERSONAL_"+suffix;
        IdentityUser user=users.save(new IdentityUser(scenario().email,"Session BDD",null));
        Application savannah=applications.save(new Application(scenario().savannahCode,"Savannah BDD", com.savannah.identity.bdd.support.BddFixtures.appUrl(scenario().savannahCode,"login"), com.savannah.identity.bdd.support.BddFixtures.appUrl(scenario().savannahCode,"activate"), com.savannah.identity.bdd.support.BddFixtures.appUrl(scenario().savannahCode,"reset-password")));
        Application personal=applications.save(new Application(scenario().personalCode,"Personal BDD", com.savannah.identity.bdd.support.BddFixtures.appUrl(scenario().personalCode,"login"), com.savannah.identity.bdd.support.BddFixtures.appUrl(scenario().personalCode,"activate"), com.savannah.identity.bdd.support.BddFixtures.appUrl(scenario().personalCode,"reset-password")));
        ApplicationAccount sa=accounts.save(new ApplicationAccount(user.getId(),savannah.getId(),ApplicationAccountStatus.ACTIVE, Instant.now()));
        ApplicationAccount pa=accounts.save(new ApplicationAccount(user.getId(),personal.getId(),ApplicationAccountStatus.ACTIVE, Instant.now()));
        scenario().savannahId=savannah.getId();
        scenario().personalId=personal.getId();
        methods.save(new ApplicationAccountAuthMethod(sa.getId(),"PASSWORD",EntityStatus.ACTIVE));
        methods.save(new ApplicationAccountAuthMethod(pa.getId(),"PASSWORD",EntityStatus.ACTIVE));
        credentials.save(new ApplicationPasswordCredential(sa.getId(),encoder.encode("Correct-Horse-42!"),Instant.now()));
        credentials.save(new ApplicationPasswordCredential(pa.getId(),encoder.encode("Correct-Horse-42!"),Instant.now()));
    }

    @When("the user authenticates separately to Savannah and Personal")
    public void authenticateEachApp() {
        scenario().savannahReference=sessions.authenticate(scenario().email,scenario().savannahCode,"Correct-Horse-42!","127.0.0.1").reference();
        scenario().personalReference=sessions.authenticate(scenario().email,scenario().personalCode,"Correct-Horse-42!","127.0.0.1").reference();
    }

    @Then("each application context resolves only within its own application")
    public void verifyIsolation() {
        assertThat(sessions.resolve(scenario().savannahReference,scenario().savannahId)).isNotNull();
        assertThat(sessions.resolve(scenario().personalReference,scenario().personalId)).isNotNull();
        assertThat(sessions.resolve(scenario().savannahReference,scenario().personalId)).isNull();
        assertThat(sessions.resolve(scenario().personalReference,scenario().savannahId)).isNull();
    }

    @When("the Personal context is revoked")
    public void revokePersonal() { assertThat(sessions.revoke(scenario().personalReference,scenario().personalId)).isTrue();
    }

    @Then("Savannah remains authenticated and Personal requires authentication")
    public void verifyIndependentRevocation() {
        assertThat(sessions.resolve(scenario().savannahReference,scenario().savannahId)).isNotNull();
        assertThat(sessions.resolve(scenario().personalReference,scenario().personalId)).isNull();
    }

    private final com.savannah.identity.bdd.support.ScenarioContext context;

    private State scenario() { return context.state(State.class, State::new); }

    static class State {
        String email, savannahCode, personalCode, savannahReference, personalReference;
        UUID savannahId, personalId;
    }
}
