package com.savannah.identity.bdd;

import static org.assertj.core.api.Assertions.assertThat;

import com.savannah.identity.service.GoogleOidcClaimsValidator;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.time.Instant;
import java.util.List;
import org.springframework.beans.factory.annotation.Autowired;

public class GoogleOidcSteps {

    @Autowired
    private GoogleOidcClaimsValidator validator;

    private String issuer;
    private String subject;
    private List<String> audiences;
    private Object emailVerified;
    private Instant expiresAt;
    private boolean accepted;

    @Given("valid Google ID token claims")
    public void validGoogleClaims() {
        issuer = "http://localhost:9561";
        subject = "google-bdd-subject";
        audiences = List.of("identity-google-local");
        emailVerified = Boolean.TRUE;
        expiresAt = Instant.now().plusSeconds(600);
        accepted = false;
    }

    @Given("Google ID token claims have an unverified email")
    public void unverifiedEmail() {
        validGoogleClaims();
        emailVerified = Boolean.FALSE;
    }

    @Given("Google ID token claims have an unexpected issuer")
    public void wrongIssuer() {
        validGoogleClaims();
        issuer = "https://attacker.example";
    }

    @Given("Google ID token claims have a different audience")
    public void wrongAudience() {
        validGoogleClaims();
        audiences = List.of("another-client");
    }

    @Given("Google ID token claims are expired")
    public void expiredToken() {
        validGoogleClaims();
        expiresAt = Instant.now().minusSeconds(5);
    }

    @When("the Identity Service validates Google claims")
    public void validateGoogleClaims() {
        try {
            validator.validate(issuer, subject, audiences, emailVerified, expiresAt,
                    "http://localhost:9561", "identity-google-local", Instant.now());
            accepted = true;
        } catch (org.springframework.security.oauth2.core.OAuth2AuthenticationException rejected) {
            accepted = false;
        }
    }

    @Then("the Google identity claims are accepted")
    public void claimsAccepted() {
        assertThat(accepted).isTrue();
    }

    @Then("the Google identity claims are rejected")
    public void claimsRejected() {
        assertThat(accepted).isFalse();
    }
}
