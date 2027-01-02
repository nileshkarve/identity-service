package com.savannah.identity.bdd;
import lombok.RequiredArgsConstructor;

import static org.assertj.core.api.Assertions.assertThat;

import com.savannah.identity.service.GoogleOidcRegistrationService;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.time.Instant;
import java.util.List;

@RequiredArgsConstructor
public class GoogleOidcSteps {

    private final GoogleOidcRegistrationService validator;








    @Given("valid Google ID token claims")
    public void validGoogleClaims() {
        scenario().issuer = "http://localhost:9561";
        scenario().subject = "google-bdd-subject";
        scenario().audiences = List.of("identity-google-local");
        scenario().emailVerified = Boolean.TRUE;
        scenario().expiresAt = Instant.now().plusSeconds(600);
        scenario().accepted = false;
    }

    @Given("Google ID token claims have an unverified email")
    public void unverifiedEmail() {
        validGoogleClaims();
        scenario().emailVerified = Boolean.FALSE;
    }

    @Given("Google ID token claims have an unexpected issuer")
    public void wrongIssuer() {
        validGoogleClaims();
        scenario().issuer = "https://attacker.example";
    }

    @Given("Google ID token claims have a different audience")
    public void wrongAudience() {
        validGoogleClaims();
        scenario().audiences = List.of("another-client");
    }

    @Given("Google ID token claims are expired")
    public void expiredToken() {
        validGoogleClaims();
        scenario().expiresAt = Instant.now().minusSeconds(5);
    }

    @When("the Identity Service validates Google claims")
    public void validateGoogleClaims() {
        try {
            validator.validateClaims(scenario().issuer, scenario().subject, scenario().audiences, scenario().emailVerified, scenario().expiresAt, "identity-google-local", Instant.now());
            scenario().accepted = true;
        } catch (org.springframework.security.oauth2.core.OAuth2AuthenticationException rejected) {
            scenario().accepted = false;
        }
    }

    @Then("the Google identity claims are accepted")
    public void claimsAccepted() {
        assertThat(scenario().accepted).isTrue();
    }

    @Then("the Google identity claims are rejected")
    public void claimsRejected() {
        assertThat(scenario().accepted).isFalse();
    }
    @Given("Google ID token claims have {string}")
    public void invalidClaims(String condition) {
        switch (condition) {
            case "unverified email" -> unverifiedEmail();
            case "unexpected issuer" -> wrongIssuer();
            case "different audience" -> wrongAudience();
            case "expired token" -> expiredToken();
            default -> throw new IllegalArgumentException(condition);
        }
    }
    private final com.savannah.identity.bdd.support.ScenarioContext context;

    private State scenario() { return context.state(State.class, State::new); }

    static class State {
        String issuer;
        String subject;
        List<String> audiences;
        Object emailVerified;
        Instant expiresAt;
        boolean accepted;
    }
}
