package com.savannah.identity.bdd;

import static org.assertj.core.api.Assertions.assertThat;

import com.savannah.identity.domain.ApplicationPasswordCredential;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.time.Instant;
import java.util.UUID;

public class ApplicationAccountIsolationSteps {

    private UUID savannahAccountId;
    private UUID personalAccountId;
    private ApplicationPasswordCredential savannahCredential;
    private ApplicationPasswordCredential personalCredential;

    @Given("a global identity has separate Savannah and Personal account identifiers")
    public void separateAccountIdentifiers() {
        savannahAccountId = UUID.randomUUID();
        personalAccountId = UUID.randomUUID();
        assertThat(savannahAccountId).isNotEqualTo(personalAccountId);
    }

    @When("separate password credentials are created for both accounts")
    public void createSeparateCredentials() {
        savannahCredential = new ApplicationPasswordCredential(
                savannahAccountId, "argon2-hash-savannah", Instant.now());
        personalCredential = new ApplicationPasswordCredential(
                personalAccountId, "argon2-hash-personal", Instant.now());
    }

    @Then("each credential belongs to only its own application account")
    public void assertCredentialIsolation() {
        assertThat(savannahCredential.getApplicationAccountId()).isEqualTo(savannahAccountId);
        assertThat(personalCredential.getApplicationAccountId()).isEqualTo(personalAccountId);
        assertThat(savannahCredential.getPasswordHash()).isNotEqualTo(personalCredential.getPasswordHash());
    }
}
