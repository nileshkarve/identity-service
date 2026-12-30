package com.savannah.identity.bdd.support;

import com.savannah.identity.entity.Application;
import com.savannah.identity.entity.ApplicationAccount;
import com.savannah.identity.entity.IdentityUser;
import io.cucumber.spring.ScenarioScope;
import org.springframework.stereotype.Component;

@Component
@ScenarioScope
public class BddScenarioState {
    private Application application;
    private IdentityUser user;
    private ApplicationAccount account;
    private String email;
    private String applicationCode;
    private String password;

    public void setPasswordAccount(BddFixtures.PasswordAccount fixture) {
        application = fixture.application();
        user = fixture.user();
        account = fixture.account();
        email = fixture.user().getEmail();
        applicationCode = fixture.application().getCode();
        password = fixture.rawPassword();
    }

    public Application application() { return application; }
    public IdentityUser user() { return user; }
    public ApplicationAccount account() { return account; }
    public String email() { return email; }
    public String applicationCode() { return applicationCode; }
    public String password() { return password; }
}
