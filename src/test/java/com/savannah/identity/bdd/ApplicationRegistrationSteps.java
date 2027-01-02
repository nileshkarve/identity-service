package com.savannah.identity.bdd;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.savannah.identity.dto.RegistrationRequest;
import com.savannah.identity.entity.Application;
import com.savannah.identity.entity.ApplicationOauthClient;
import com.savannah.identity.repository.ApplicationAccountRepository;
import com.savannah.identity.repository.ApplicationOauthClientRepository;
import com.savannah.identity.repository.ApplicationRepository;
import com.savannah.identity.repository.ApplicationAccountAuthMethodRepository;
import com.savannah.identity.repository.ApplicationPasswordCredentialRepository;
import com.savannah.identity.repository.IdentityUserRepository;
import com.savannah.identity.service.AccountActivationService;
import com.savannah.identity.service.ApplicationAccountRegistrationService;
import com.savannah.identity.service.ApplicationPasswordService;
import com.savannah.identity.service.IdempotencyConflictException;
import com.savannah.identity.bdd.support.RecordingJavaMailSender;
import com.savannah.identity.entity.*;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.UUID;
import java.time.Instant;
import org.springframework.mail.MailSendException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.client.RestTestClient;
import java.util.Map;

public class ApplicationRegistrationSteps {
    public ApplicationRegistrationSteps(com.savannah.identity.bdd.support.ApplicationRegistrationStepsDependencies.Group0 group0, com.savannah.identity.bdd.support.ApplicationRegistrationStepsDependencies.Group1 group1) {
        this.context = group0.context();
        this.applications = group0.applications();
        this.clients = group0.clients();
        this.users = group0.users();
        this.accounts = group0.accounts();
        this.registrations = group0.registrations();
        this.activation = group0.activation();
        this.passwords = group1.passwords();
        this.mail = group1.mail();
        this.authMethods = group1.authMethods();
        this.credentials = group1.credentials();
        this.passwordEncoder = group1.passwordEncoder();
        this.client = group1.client();
    }

    private final ApplicationRepository applications;
    private final ApplicationOauthClientRepository clients;
    private final IdentityUserRepository users;
    private final ApplicationAccountRepository accounts;
    private final ApplicationAccountRegistrationService registrations;
    private final AccountActivationService activation;
    private final ApplicationPasswordService passwords;
    private final RecordingJavaMailSender mail;
    private final ApplicationAccountAuthMethodRepository authMethods;
    private final ApplicationPasswordCredentialRepository credentials;
    private final PasswordEncoder passwordEncoder;
    private final RestTestClient client;










    @Given("a registered BFF client for password application registration")
    public void registeredBffClient() {
        mail.clear();
        scenario().appCode = "SAVANNAH_" + UUID.randomUUID().toString().replace("-", "").substring(0, 8).toUpperCase();
        scenario().clientId = "bff-" + UUID.randomUUID() + "@service.test";
        registerClient(scenario().appCode, scenario().clientId);
        IdentityUser serviceCaller=users.saveAndFlush(new IdentityUser(scenario().clientId,"BFF Service Caller",null));
        Application console=applications.findByCode("IDENTITY_CONSOLE").orElseThrow();
        ApplicationAccount consoleAccount=accounts.saveAndFlush(new ApplicationAccount(serviceCaller.getId(),console.getId(),ApplicationAccountStatus.ACTIVE, Instant.now()));
        authMethods.saveAndFlush(new ApplicationAccountAuthMethod(consoleAccount.getId(),"PASSWORD",EntityStatus.ACTIVE));
        credentials.saveAndFlush(new ApplicationPasswordCredential(consoleAccount.getId(),passwordEncoder.encode("BFF-Caller-Password-123"),Instant.now()));
        scenario().email = "registration-" + UUID.randomUUID() + "@identity.test";
        scenario().idempotencyKey = UUID.randomUUID().toString();
        scenario().conflict = false;
    }

    @When("the BFF submits a passwordless registration")
    public void submitRegistration() {
        scenario().result = registrations.register(scenario().clientId, scenario().idempotencyKey,
                new com.savannah.identity.dto.RegistrationRequest(scenario().email, "Registration User", null, "PASSWORD"));
    }

    @Then("the application account is pending and one activation email was sent")
    public void pendingWithEmail() {
        assertThat(scenario().result.status()).isEqualTo(202);
        assertThat(scenario().result.body()).contains("PENDING_VERIFICATION", "activationEmailSent", "true");
        assertThat(mail.messageCount()).isEqualTo(1);
    }

    @When("the same registration is retried with the same idempotency key")
    public void replayRegistration() {
        var replay = registrations.register(scenario().clientId, scenario().idempotencyKey,
                new com.savannah.identity.dto.RegistrationRequest(scenario().email, "Registration User", null, "PASSWORD"));
        assertThat(replay).isEqualTo(scenario().result);
    }

    @Then("the retry replays the original outcome without another email")
    public void assertReplay() {
        assertThat(mail.messageCount()).isEqualTo(1);
    }

    @When("the same key is reused for a different registration")
    public void conflictingRegistration() {
        assertThatThrownBy(() -> registrations.register(scenario().clientId, scenario().idempotencyKey,
                new com.savannah.identity.dto.RegistrationRequest(scenario().email, "Different Name", null, "PASSWORD")))
                .isInstanceOf(IdempotencyConflictException.class);
        scenario().conflict = true;
    }

    @Then("the registration request conflicts")
    public void assertConflict() { assertThat(scenario().conflict).isTrue();
    }

    @When("the BFF includes an untrusted application code or a password in its request")
    public void untrustedRegistrationFields() {
        String targetEmail="untrusted-"+UUID.randomUUID()+"@identity.test";
        var response=client.post().uri("/internal/v1/application-accounts")
                .headers(h->{h.setBasicAuth(scenario().clientId,"BFF-Caller-Password-123");h.set("Idempotency-Key",UUID.randomUUID().toString());})
                .contentType(MediaType.APPLICATION_JSON)
                .body(Map.of("email",targetEmail,"displayName","Untrusted","authMethod","PASSWORD","applicationCode","PERSONAL","password","plaintext-secret"))
                .exchange();
        scenario().conflict=response.returnResult(String.class).getStatus().is4xxClientError();
        scenario().email=targetEmail;
    }

    @Then("the untrusted fields are rejected without creating an account")
    public void untrustedFieldsRejected() {
        assertThat(scenario().conflict).isTrue();
        assertThat(users.findByEmail(scenario().email)).isEmpty();
    }

    @When("the BFF registration email delivery fails")
    public void registrationEmailFails() {
        mail.failNextSend();
        assertThatThrownBy(() -> registrations.register(scenario().clientId, scenario().idempotencyKey,
                new com.savannah.identity.dto.RegistrationRequest(scenario().email, "Registration User", null, "PASSWORD")))
                .isInstanceOf(MailSendException.class);
    }

    @Then("the failed registration leaves no global user or application account")
    public void assertNoOrphan() {
        assertThat(users.findByEmail(scenario().email)).isEmpty();
        assertThat(mail.activationEmailSent()).isFalse();
    }

    @When("the activation link sets a password for that account")
    public void activateWithPassword() {
        String messageText = mail.latestMessage().getText();
        assert messageText != null;
        String token = tokenFrom(messageText);
        activation.activate(token, "Savannah-Password-A-123");
    }

    @Then("the password authenticates only the Savannah application account")
    public void passwordIsApplicationScoped() {
        assertThat(passwords.authenticate(scenario().email, scenario().appCode, "Savannah-Password-A-123", "192.0.2.10")).isNotNull();
        assertThatThrownBy(() -> passwords.authenticate(scenario().email, scenario().secondAppCode, "Savannah-Password-A-123", "192.0.2.10"))
                .isInstanceOf(org.springframework.security.authentication.BadCredentialsException.class);
    }

    @Given("a second password application has a separate BFF client")
    public void secondApp() {
        scenario().secondAppCode = "PERSONAL_" + UUID.randomUUID().toString().replace("-", "").substring(0, 8).toUpperCase();
        scenario().secondClientId = "bff-" + UUID.randomUUID();
        registerClient(scenario().secondAppCode, scenario().secondClientId);
    }

    @When("the same global email registers for the second application")
    public void registerSecondApp() {
        var second = registrations.register(scenario().secondClientId, UUID.randomUUID().toString(),
                new RegistrationRequest(scenario().email, "Registration User", null, "PASSWORD"));
        assertThat(second.status()).isEqualTo(202);
        String messageText = mail.latestMessage().getText();
        assert messageText != null;
        String token = tokenFrom(messageText);
        activation.activate(token, "Personal-Password-B-456");
    }

    @Then("the global user has two accounts with isolated passwords")
    public void assertTwoAccounts() {
        var user = users.findByEmail(scenario().email).orElseThrow();
        assertThat(accounts.findByIdentityUserIdAndApplicationId(user.getId(),
                applications.findByCode(scenario().appCode).orElseThrow().getId())).isPresent();
        assertThat(accounts.findByIdentityUserIdAndApplicationId(user.getId(),
                applications.findByCode(scenario().secondAppCode).orElseThrow().getId())).isPresent();
        assertThat(passwords.authenticate(scenario().email, scenario().appCode, "Savannah-Password-A-123", "192.0.2.11")).isNotNull();
        assertThat(passwords.authenticate(scenario().email, scenario().secondAppCode, "Personal-Password-B-456", "192.0.2.11")).isNotNull();
        assertThatThrownBy(() -> passwords.authenticate(scenario().email, scenario().appCode, "Personal-Password-B-456", "192.0.2.12"))
                .isInstanceOf(org.springframework.security.authentication.BadCredentialsException.class);
        assertThatThrownBy(() -> passwords.authenticate(scenario().email, scenario().secondAppCode, "Savannah-Password-A-123", "192.0.2.12"))
                .isInstanceOf(org.springframework.security.authentication.BadCredentialsException.class);
    }

    private void registerClient(String code, String id) {
        Application application = applications.saveAndFlush(new Application(code, code + " application",
                com.savannah.identity.bdd.support.BddFixtures.appUrl(code, "login"), com.savannah.identity.bdd.support.BddFixtures.appUrl(code, "activate"), com.savannah.identity.bdd.support.BddFixtures.appUrl(code, "reset-password")));
        clients.saveAndFlush(new ApplicationOauthClient(application.getId(), id, "CONFIDENTIAL_BFF", "openid,email"));
    }

    private String tokenFrom(String body) {
        String query = URI.create(body.lines().filter(line -> line.startsWith("http")).findFirst().orElseThrow()).getRawQuery();
        return URLDecoder.decode(query.substring("token=".length()), StandardCharsets.UTF_8);
    }
    private final com.savannah.identity.bdd.support.ScenarioContext context;

    private State scenario() { return context.state(State.class, State::new); }

    static class State {
        String appCode;
        String clientId;
        String email;
        String idempotencyKey;
        ApplicationAccountRegistrationService.RegistrationResult result;
        boolean conflict;
        String secondAppCode;
        String secondClientId;
    }
}
