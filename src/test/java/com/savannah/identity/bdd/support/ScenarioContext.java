package com.savannah.identity.bdd.support;

import com.savannah.identity.entity.Application;
import com.savannah.identity.entity.ApplicationAccount;
import com.savannah.identity.entity.IdentityUser;
import io.cucumber.spring.ScenarioScope;
import org.springframework.stereotype.Component;

@Component
@ScenarioScope
public class ScenarioContext {
    private Application application;
    private IdentityUser user;
    private ApplicationAccount account;
    private String email;
    private String applicationCode;
    private String password;

    private final java.util.Map<String, Object> attributes = new java.util.HashMap<>();
    private org.springframework.test.web.servlet.client.EntityExchangeResult<String> lastResponse;

    public void setLastResponse(org.springframework.test.web.servlet.client.EntityExchangeResult<String> response) {
        lastResponse = response;
    }
    public org.springframework.test.web.servlet.client.EntityExchangeResult<String> lastResponse() { return lastResponse; }
    public <T> T state(Class<T> type, java.util.function.Supplier<T> factory) {
        return type.cast(attributes.computeIfAbsent(type.getName(), ignored -> factory.get()));
    }

    public void put(String key, Object value) { attributes.put(key, value); }
    public <T> T get(String key, Class<T> type) { return type.cast(attributes.get(key)); }
    public void clear() {
        application = null; user = null; account = null; email = null;
        applicationCode = null; password = null; lastResponse = null; attributes.clear();
    }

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
