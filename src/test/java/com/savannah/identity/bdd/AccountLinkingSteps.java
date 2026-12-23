package com.savannah.identity.bdd;

import static org.assertj.core.api.Assertions.assertThat;

import com.savannah.identity.domain.EntityStatus;
import com.savannah.identity.domain.ExternalIdentity;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.time.Instant;
import java.util.UUID;

public class AccountLinkingSteps {

    private UUID originalUserId;
    private ExternalIdentity externalIdentity;
    private boolean transferRejected;

    @Given("an external provider identity belongs to a global user")
    public void externalIdentityBelongsToUser() {
        originalUserId = UUID.randomUUID();
        externalIdentity = new ExternalIdentity(
                originalUserId, "https://accounts.google.com", "google-subject-" + UUID.randomUUID());
        transferRejected = false;
    }

    @When("that external identity is unlinked")
    public void unlinkExternalIdentity() {
        externalIdentity.unlink(Instant.now());
    }

    @Then("the provider identity is disabled and records its unlink time")
    public void assertUnlinked() {
        assertThat(externalIdentity.getStatus()).isEqualTo(EntityStatus.DISABLED);
        assertThat(externalIdentity.getUnlinkedAt()).isNotNull();
    }

    @When("a different global user attempts to relink the provider subject")
    public void attemptCrossUserRelink() {
        try {
            externalIdentity.relink(UUID.randomUUID(), Instant.now());
        } catch (IllegalArgumentException expected) {
            transferRejected = true;
        }
    }

    @Then("the subject transfer is rejected")
    public void assertTransferRejected() {
        assertThat(transferRejected).isTrue();
        assertThat(externalIdentity.getIdentityUserId()).isEqualTo(originalUserId);
    }
}
