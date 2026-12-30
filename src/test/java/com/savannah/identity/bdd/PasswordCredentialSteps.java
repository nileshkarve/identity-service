package com.savannah.identity.bdd;

import static org.assertj.core.api.Assertions.assertThat;

import com.savannah.identity.entity.ApplicationAccount;
import com.savannah.identity.entity.ApplicationAccountStatus;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;

public class PasswordCredentialSteps {

    private ApplicationAccount account;
    private Instant now;

    @Given("an active application account with no failed password attempts")
    public void activeAccount() {
        account = new ApplicationAccount(UUID.randomUUID(), UUID.randomUUID(),
                ApplicationAccountStatus.ACTIVE, Instant.now());
        now = Instant.now();
    }

    @When("five consecutive password failures occur")
    public void recordFailures() {
        for (int attempt = 1; attempt <= 5; attempt++) {
            Instant lockUntil = attempt >= 5 ? now.plus(Duration.ofMinutes(1)) : null;
            account.recordFailedLogin(now.plusSeconds(attempt), lockUntil);
        }
    }

    @Then("the account is temporarily locked")
    public void assertLocked() {
        assertThat(account.isTemporarilyLocked(now.plusSeconds(6))).isTrue();
        assertThat(account.getFailedLoginAttempts()).isEqualTo(5);
    }

    @When("the account is successfully authenticated")
    public void successfulAuthentication() {
        account.resetFailedLogins();
    }

    @Then("the temporary lock is cleared")
    public void assertUnlocked() {
        assertThat(account.isTemporarilyLocked(Instant.now())).isFalse();
        assertThat(account.getFailedLoginAttempts()).isZero();
    }
}
