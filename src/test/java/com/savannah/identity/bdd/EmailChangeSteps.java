package com.savannah.identity.bdd;

import static org.assertj.core.api.Assertions.assertThat;

import com.savannah.identity.bdd.support.RecordingJavaMailSender;
import com.savannah.identity.entity.*;
import com.savannah.identity.repository.*;
import com.savannah.identity.service.EmailChangeService;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.web.servlet.client.RestTestClient;

public class EmailChangeSteps {
    public EmailChangeSteps(com.savannah.identity.bdd.support.EmailChangeStepsDependencies.Group0 group0, com.savannah.identity.bdd.support.EmailChangeStepsDependencies.Group1 group1) {
        this.context = group0.context();
        this.users = group0.users();
        this.applications = group0.applications();
        this.accounts = group0.accounts();
        this.authMethods = group0.authMethods();
        this.credentials = group0.credentials();
        this.passwordEncoder = group0.passwordEncoder();
        this.mail = group1.mail();
        this.client = group1.client();
        this.emailChanges = group1.emailChanges();
    }

    private final IdentityUserRepository users;
    private final ApplicationRepository applications;
    private final ApplicationAccountRepository accounts;
    private final ApplicationAccountAuthMethodRepository authMethods;
    private final ApplicationPasswordCredentialRepository credentials;
    private final PasswordEncoder passwordEncoder;
    private final RecordingJavaMailSender mail;
    private final RestTestClient client;
    private final EmailChangeService emailChanges;







    @Given("an authenticated identity requests an email change")
    public void authenticatedIdentity() {
        scenario().currentEmail = "email-change-" + UUID.randomUUID() + "@identity.test";
        scenario().newEmail = "new-address-" + UUID.randomUUID() + "@identity.test";
        scenario().password = "Email-Change-Password-2026!";
        IdentityUser user = users.saveAndFlush(new IdentityUser(scenario().currentEmail, "Email Change User", null));
        Application console = applications.findByCode("IDENTITY_CONSOLE").orElseThrow();
        ApplicationAccount account = accounts.saveAndFlush(new ApplicationAccount(
                user.getId(), console.getId(), ApplicationAccountStatus.ACTIVE, Instant.now()));
        authMethods.saveAndFlush(new ApplicationAccountAuthMethod(account.getId(), "PASSWORD", EntityStatus.ACTIVE));
        credentials.saveAndFlush(new ApplicationPasswordCredential(account.getId(),
                passwordEncoder.encode(scenario().password), Instant.now()));
        mail.clear();
    }

    @When("the identity requests confirmation at the new email address")
    public void requestEmailChange() {
        scenario().status = client.post().uri("/api/v1/users/me/email-change/challenges")
                .headers(headers -> BrowserRequests.console(client, headers, scenario().currentEmail, scenario().password))
                .contentType(MediaType.APPLICATION_JSON).body(Map.of("newEmail", scenario().newEmail))
                .exchange().returnResult(String.class).getStatus().value();
        assertThat(scenario().status).as("email-change challenge response status").isEqualTo(202);
        var message = mail.latestMessageTo(scenario().newEmail);
        String url = message.getText().lines().filter(line -> line.startsWith("http")).findFirst().orElseThrow();
        String raw = URI.create(url).getRawQuery().substring("emailChangeToken=".length());
        scenario().token = URLDecoder.decode(raw, StandardCharsets.UTF_8);
    }

    @Then("the new address receives a one-time email-change challenge")
    public void newAddressReceivesChallenge() {
        assertThat(scenario().status).isEqualTo(202);
        assertThat(mail.sentTo(scenario().newEmail)).isTrue();
        assertThat(users.findByEmail(scenario().currentEmail)).isPresent();
        assertThat(users.findByEmail(scenario().newEmail)).isEmpty();
    }

    @When("the identity redeems the email-change challenge")
    public void redeemEmailChange() {
        scenario().status = client.post().uri("/api/v1/users/me/email-change")
                .headers(headers -> BrowserRequests.console(client, headers, scenario().currentEmail, scenario().password))
                .contentType(MediaType.APPLICATION_JSON).body(Map.of("token", scenario().token))
                .exchange().returnResult(String.class).getStatus().value();
    }

    @Then("the new address is verified and the old address can no longer authenticate")
    public void changedIdentity() {
        assertThat(scenario().status).isEqualTo(204);
        IdentityUser user = users.findByEmail(scenario().newEmail).orElseThrow();
        assertThat(user.getEmailVerifiedAt()).isNotNull();
        assertThat(users.findByEmail(scenario().currentEmail)).isEmpty();
        client.get().uri("/api/v1/users/me").headers(headers -> BrowserRequests.console(client, headers, scenario().newEmail, scenario().password))
                .exchange().expectStatus().isOk();
        client.get().uri("/api/v1/users/me").headers(headers -> BrowserRequests.console(client, headers, scenario().currentEmail, scenario().password))
                .exchange().expectStatus().isUnauthorized();
    }

    @Then("the consumed email-change challenge cannot be used again")
    public void challengeIsSingleUse() {
        scenario().status = client.post().uri("/api/v1/users/me/email-change")
                .headers(headers -> BrowserRequests.console(client, headers, scenario().newEmail, scenario().password))
                .contentType(MediaType.APPLICATION_JSON).body(Map.of("token", scenario().token))
                .exchange().returnResult(String.class).getStatus().value();
        assertThat(scenario().status).isEqualTo(400);
    }

    @Given("another identity already owns the requested email address")
    public void emailAlreadyOwned() {
        authenticatedIdentity();
        users.saveAndFlush(new IdentityUser(scenario().newEmail, "Existing Owner", null));
    }

    @When("the identity requests the already-owned email address")
    public void requestOwnedAddress() {
        scenario().status = client.post().uri("/api/v1/users/me/email-change/challenges")
                .headers(headers -> BrowserRequests.console(client, headers, scenario().currentEmail, scenario().password))
                .contentType(MediaType.APPLICATION_JSON).body(Map.of("newEmail", scenario().newEmail))
                .exchange().returnResult(String.class).getStatus().value();
    }

    @Then("the request is rejected without sending a challenge")
    public void ownedAddressRejected() {
        assertThat(scenario().status).isEqualTo(409);
        assertThat(mail.sentTo(scenario().newEmail)).isFalse();
    }
    private final com.savannah.identity.bdd.support.ScenarioContext context;

    private State scenario() { return context.state(State.class, State::new); }

    static class State {
        String currentEmail;
        String newEmail;
        String password;
        String token;
        int status;
    }
}
