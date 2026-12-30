package com.savannah.identity.bdd;

import static org.assertj.core.api.Assertions.assertThat;

import com.savannah.identity.bdd.support.BddScenarioState;
import com.savannah.identity.dto.LoginRequest;
import com.savannah.identity.dto.ResetRequest;
import com.savannah.identity.dto.CompleteResetRequest;
import com.savannah.identity.repository.ApplicationAccountRepository;
import java.util.ArrayList;
import java.util.List;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.client.RestTestClient;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;

public class SecurityRegressionSteps {
    @Autowired private BddScenarioState state;
    @Autowired private ApplicationAccountRepository accounts;
    @Autowired private RestTestClient client;

    private final List<Integer> loginStatuses = new ArrayList<>();
    private int passwordResetStatus;
    private int passwordResetCompleteStatus;

    @When("five wrong passwords are submitted through the HTTP session login")
    public void submitFiveWrongPasswords() {
        loginStatuses.clear();
        for (int attempt = 0; attempt < 5; attempt++) {
            loginStatuses.add(login("incorrect-password"));
        }
    }

    @Then("the lockout persists and blocks a sixth HTTP login attempt")
    public void persistedLockoutBlocksSixthAttempt() {
        assertThat(loginStatuses).containsOnly(401);
        var account = accounts.findById(state.account().getId()).orElseThrow();
        assertThat(account.getFailedLoginAttempts()).isEqualTo(5);
        assertThat(account.getLockedUntil()).isNotNull();
        assertThat(login(state.password() + "-wrong")).isEqualTo(401);
        assertThat(accounts.findById(state.account().getId()).orElseThrow().getFailedLoginAttempts()).isEqualTo(5);
    }

    @When("unauthenticated password reset endpoints are called without a CSRF token")
    public void callPublicPasswordResetEndpoints() {
        var reset = client.post().uri("/api/v1/public/password-resets")
                .contentType(MediaType.APPLICATION_JSON)
                .body(new ResetRequest(state.email(), state.applicationCode()))
                .exchange().returnResult(String.class);
        passwordResetStatus = reset.getStatus().value();
        var complete = client.post().uri("/api/v1/public/password-resets/complete")
                .contentType(MediaType.APPLICATION_JSON)
                .body(new CompleteResetRequest("not-a-real-token", "Valid-New-Password-2026!"))
                .exchange().returnResult(String.class);
        passwordResetCompleteStatus = complete.getStatus().value();
    }

    @Then("password reset requests do not fail CSRF validation")
    public void passwordResetIsNotCsrfRejected() {
        assertThat(passwordResetStatus).isEqualTo(202);
        assertThat(passwordResetCompleteStatus).isEqualTo(400);
    }

    private int login(String password) {
        return client.post().uri("/api/v1/authentication-sessions")
                .contentType(MediaType.APPLICATION_JSON)
                .body(new LoginRequest(state.email(), state.applicationCode(), password))
                .exchange().returnResult(String.class).getStatus().value();
    }
}
