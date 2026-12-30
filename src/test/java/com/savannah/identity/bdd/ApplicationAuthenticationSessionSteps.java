package com.savannah.identity.bdd;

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
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.crypto.password.PasswordEncoder;

public class ApplicationAuthenticationSessionSteps {
    @Autowired IdentityUserRepository users;
    @Autowired ApplicationRepository applications;
    @Autowired ApplicationAccountRepository accounts;
    @Autowired ApplicationAccountAuthMethodRepository methods;
    @Autowired ApplicationPasswordCredentialRepository credentials;
    @Autowired AuthSessionService sessions;
    @Autowired PasswordEncoder encoder;
    private String email, savannahCode, personalCode, savannahReference, personalReference;
    private UUID savannahId, personalId;

    @Given("the user has active Savannah and Personal password accounts")
    public void createAccounts() {
        String suffix=UUID.randomUUID().toString().replace("-","").substring(0,12).toUpperCase();
        email="session-"+suffix.toLowerCase()+"@identity.test";
        savannahCode="SAVANNAH_"+suffix;
        personalCode="PERSONAL_"+suffix;
        IdentityUser user=users.save(new IdentityUser(email,"Session BDD",null));
        Application savannah=applications.save(new Application(savannahCode,"Savannah BDD", com.savannah.identity.bdd.support.BddFixtures.appUrl(savannahCode,"login"), com.savannah.identity.bdd.support.BddFixtures.appUrl(savannahCode,"activate"), com.savannah.identity.bdd.support.BddFixtures.appUrl(savannahCode,"reset-password")));
        Application personal=applications.save(new Application(personalCode,"Personal BDD", com.savannah.identity.bdd.support.BddFixtures.appUrl(personalCode,"login"), com.savannah.identity.bdd.support.BddFixtures.appUrl(personalCode,"activate"), com.savannah.identity.bdd.support.BddFixtures.appUrl(personalCode,"reset-password")));
        ApplicationAccount sa=accounts.save(new ApplicationAccount(user.getId(),savannah.getId(),ApplicationAccountStatus.ACTIVE, Instant.now()));
        ApplicationAccount pa=accounts.save(new ApplicationAccount(user.getId(),personal.getId(),ApplicationAccountStatus.ACTIVE, Instant.now()));
        savannahId=savannah.getId();
        personalId=personal.getId();
        methods.save(new ApplicationAccountAuthMethod(sa.getId(),"PASSWORD",EntityStatus.ACTIVE));
        methods.save(new ApplicationAccountAuthMethod(pa.getId(),"PASSWORD",EntityStatus.ACTIVE));
        credentials.save(new ApplicationPasswordCredential(sa.getId(),encoder.encode("Correct-Horse-42!"),Instant.now()));
        credentials.save(new ApplicationPasswordCredential(pa.getId(),encoder.encode("Correct-Horse-42!"),Instant.now()));
    }

    @When("the user authenticates separately to Savannah and Personal")
    public void authenticateEachApp() {
        savannahReference=sessions.authenticate(email,savannahCode,"Correct-Horse-42!","127.0.0.1").reference();
        personalReference=sessions.authenticate(email,personalCode,"Correct-Horse-42!","127.0.0.1").reference();
    }

    @Then("each application context resolves only within its own application")
    public void verifyIsolation() {
        assertThat(sessions.resolve(savannahReference,savannahId)).isNotNull();
        assertThat(sessions.resolve(personalReference,personalId)).isNotNull();
        assertThat(sessions.resolve(savannahReference,personalId)).isNull();
        assertThat(sessions.resolve(personalReference,savannahId)).isNull();
    }

    @When("the Personal context is revoked")
    public void revokePersonal() { assertThat(sessions.revoke(personalReference,personalId)).isTrue();
    }

    @Then("Savannah remains authenticated and Personal requires authentication")
    public void verifyIndependentRevocation() {
        assertThat(sessions.resolve(savannahReference,savannahId)).isNotNull();
        assertThat(sessions.resolve(personalReference,personalId)).isNull();
    }

}
