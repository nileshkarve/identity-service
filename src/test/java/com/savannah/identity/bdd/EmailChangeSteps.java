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
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.web.servlet.client.RestTestClient;

public class EmailChangeSteps {
    @Autowired IdentityUserRepository users;
    @Autowired ApplicationRepository applications;
    @Autowired ApplicationAccountRepository accounts;
    @Autowired ApplicationAccountAuthMethodRepository authMethods;
    @Autowired ApplicationPasswordCredentialRepository credentials;
    @Autowired PasswordEncoder passwordEncoder;
    @Autowired RecordingJavaMailSender mail;
    @Autowired RestTestClient client;
    @Autowired EmailChangeService emailChanges;

    private String currentEmail;
    private String newEmail;
    private String password;
    private String token;
    private int status;

    @Given("an authenticated identity requests an email change")
    public void authenticatedIdentity() {
        currentEmail = "email-change-" + UUID.randomUUID() + "@identity.test";
        newEmail = "new-address-" + UUID.randomUUID() + "@identity.test";
        password = "Email-Change-Password-2026!";
        IdentityUser user = users.saveAndFlush(new IdentityUser(currentEmail, "Email Change User", null));
        Application console = applications.findByCode("IDENTITY_CONSOLE").orElseThrow();
        ApplicationAccount account = accounts.saveAndFlush(new ApplicationAccount(
                user.getId(), console.getId(), ApplicationAccountStatus.ACTIVE, Instant.now()));
        authMethods.saveAndFlush(new ApplicationAccountAuthMethod(account.getId(), "PASSWORD", EntityStatus.ACTIVE));
        credentials.saveAndFlush(new ApplicationPasswordCredential(account.getId(),
                passwordEncoder.encode(password), Instant.now()));
        mail.clear();
    }

    @When("the identity requests confirmation at the new email address")
    public void requestEmailChange() {
        status = client.post().uri("/api/v1/users/me/email-change/challenges")
                .headers(headers -> headers.setBasicAuth(currentEmail, password))
                .contentType(MediaType.APPLICATION_JSON).body(Map.of("newEmail", newEmail))
                .exchange().returnResult(String.class).getStatus().value();
        assertThat(status).as("email-change challenge response status").isEqualTo(202);
        var message = mail.latestMessageTo(newEmail);
        String url = message.getText().lines().filter(line -> line.startsWith("http")).findFirst().orElseThrow();
        String raw = URI.create(url).getRawQuery().substring("emailChangeToken=".length());
        token = URLDecoder.decode(raw, StandardCharsets.UTF_8);
    }

    @Then("the new address receives a one-time email-change challenge")
    public void newAddressReceivesChallenge() {
        assertThat(status).isEqualTo(202);
        assertThat(mail.sentTo(newEmail)).isTrue();
        assertThat(users.findByEmail(currentEmail)).isPresent();
        assertThat(users.findByEmail(newEmail)).isEmpty();
    }

    @When("the identity redeems the email-change challenge")
    public void redeemEmailChange() {
        status = client.post().uri("/api/v1/users/me/email-change")
                .headers(headers -> headers.setBasicAuth(currentEmail, password))
                .contentType(MediaType.APPLICATION_JSON).body(Map.of("token", token))
                .exchange().returnResult(String.class).getStatus().value();
    }

    @Then("the new address is verified and the old address can no longer authenticate")
    public void changedIdentity() {
        assertThat(status).isEqualTo(204);
        IdentityUser user = users.findByEmail(newEmail).orElseThrow();
        assertThat(user.getEmailVerifiedAt()).isNotNull();
        assertThat(users.findByEmail(currentEmail)).isEmpty();
        client.get().uri("/api/v1/users/me").headers(headers -> headers.setBasicAuth(newEmail, password))
                .exchange().expectStatus().isOk();
        client.get().uri("/api/v1/users/me").headers(headers -> headers.setBasicAuth(currentEmail, password))
                .exchange().expectStatus().isUnauthorized();
    }

    @Then("the consumed email-change challenge cannot be used again")
    public void challengeIsSingleUse() {
        status = client.post().uri("/api/v1/users/me/email-change")
                .headers(headers -> headers.setBasicAuth(newEmail, password))
                .contentType(MediaType.APPLICATION_JSON).body(Map.of("token", token))
                .exchange().returnResult(String.class).getStatus().value();
        assertThat(status).isEqualTo(400);
    }

    @Given("another identity already owns the requested email address")
    public void emailAlreadyOwned() {
        authenticatedIdentity();
        users.saveAndFlush(new IdentityUser(newEmail, "Existing Owner", null));
    }

    @When("the identity requests the already-owned email address")
    public void requestOwnedAddress() {
        status = client.post().uri("/api/v1/users/me/email-change/challenges")
                .headers(headers -> headers.setBasicAuth(currentEmail, password))
                .contentType(MediaType.APPLICATION_JSON).body(Map.of("newEmail", newEmail))
                .exchange().returnResult(String.class).getStatus().value();
    }

    @Then("the request is rejected without sending a challenge")
    public void ownedAddressRejected() {
        assertThat(status).isEqualTo(409);
        assertThat(mail.sentTo(newEmail)).isFalse();
    }
}
