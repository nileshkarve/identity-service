package com.savannah.identity.bdd;

import static org.assertj.core.api.Assertions.assertThat;

import com.savannah.identity.domain.Application;
import com.savannah.identity.domain.ApplicationAccount;
import com.savannah.identity.domain.ApplicationAccountAuthMethod;
import com.savannah.identity.domain.ApplicationAccountStatus;
import com.savannah.identity.domain.ApplicationPasswordCredential;
import com.savannah.identity.domain.EntityStatus;
import com.savannah.identity.domain.IdentityUser;
import com.savannah.identity.repository.ApplicationAccountAuthMethodRepository;
import com.savannah.identity.repository.ApplicationAccountRepository;
import com.savannah.identity.repository.ApplicationPasswordCredentialRepository;
import com.savannah.identity.repository.ApplicationRepository;
import com.savannah.identity.repository.IdentityUserRepository;
import com.savannah.identity.service.ApplicationAuthenticationSessionService;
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
    @Autowired ApplicationAuthenticationSessionService sessions;
    @Autowired PasswordEncoder encoder;
    private String email, savannahCode, personalCode, savannahReference, personalReference;
    private UUID savannahId, personalId;

    @Given("the user has active Savannah and Personal password accounts")
    public void createAccounts() {
        String suffix=UUID.randomUUID().toString().replace("-","").substring(0,12).toUpperCase();
        email="session-"+suffix.toLowerCase()+"@identity.test";
        savannahCode="SAVANNAH_"+suffix; personalCode="PERSONAL_"+suffix;
        IdentityUser user=users.save(new IdentityUser(email,"Session BDD",null));
        Application savannah=applications.save(new Application(savannahCode,"Savannah BDD"));
        Application personal=applications.save(new Application(personalCode,"Personal BDD"));
        ApplicationAccount sa=accounts.save(new ApplicationAccount(user.getId(),savannah.getId(),ApplicationAccountStatus.ACTIVE));
        ApplicationAccount pa=accounts.save(new ApplicationAccount(user.getId(),personal.getId(),ApplicationAccountStatus.ACTIVE));
        savannahId=savannah.getId(); personalId=personal.getId();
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
    public void revokePersonal() { assertThat(sessions.revoke(personalReference,personalId)).isTrue(); }

    @Then("Savannah remains authenticated and Personal requires authentication")
    public void verifyIndependentRevocation() {
        assertThat(sessions.resolve(savannahReference,savannahId)).isNotNull();
        assertThat(sessions.resolve(personalReference,personalId)).isNull();
    }
}
