package com.savannah.identity.bdd;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.savannah.identity.service.IdempotencyConflictException;
import com.savannah.identity.service.IdempotencyCoordinator;
import com.savannah.identity.entity.Application;
import com.savannah.identity.repository.ApplicationRepository;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Autowired;

public class IdempotencySteps {

    @Autowired
    private IdempotencyCoordinator coordinator;

    private UUID applicationId;
    private String clientId;
    private String key;
    private byte[] fingerprint;
    private IdempotencyCoordinator.Decision replay;
    private boolean conflictObserved;
    @Autowired private ApplicationRepository applications;

    @Given("a fresh idempotency scope")
    public void freshScope() {
        String code = "IDEM_" + UUID.randomUUID().toString().replace("-", "").substring(0, 10).toUpperCase();
        applicationId = applications.saveAndFlush(new Application(code, code, "https://" + code.toLowerCase(java.util.Locale.ROOT) + ".savannah.test/login",
                "https://" + code.toLowerCase(java.util.Locale.ROOT) + ".savannah.test/activate", "https://" + code.toLowerCase(java.util.Locale.ROOT) + ".savannah.test/reset-password")).getId();
        clientId = "bdd-client-" + UUID.randomUUID();
        key = UUID.randomUUID().toString();
        fingerprint = new byte[32];
        java.util.Arrays.fill(fingerprint, (byte) 1);
        replay = null;
        conflictObserved = false;
    }

    @When("the request is completed and retried with the same fingerprint")
    public void completeAndRetry() {
        IdempotencyCoordinator.Decision first =
                coordinator.begin(applicationId, clientId, "BDD_OPERATION", key, fingerprint);
        assertThat(first.kind()).isEqualTo(IdempotencyCoordinator.Kind.ACQUIRED);
        coordinator.complete(first.recordId(), 202, "{\"accepted\":true}");
        replay = coordinator.begin(applicationId, clientId, "BDD_OPERATION", key, fingerprint);
    }

    @Then("the original response is replayed without executing the operation again")
    public void assertReplay() {
        assertThat(replay.kind()).isEqualTo(IdempotencyCoordinator.Kind.REPLAY);
        assertThat(replay.responseStatus()).isEqualTo(202);
        assertThat(replay.responseBody()).isEqualTo("{\"accepted\":true}");
    }

    @When("the same key is submitted with a different fingerprint")
    public void submitDifferentFingerprint() {
        coordinator.begin(applicationId, clientId, "BDD_OPERATION", key, fingerprint);
        assertThatThrownBy(() -> coordinator.begin(
                applicationId, clientId, "BDD_OPERATION", key, new byte[] { 9, 8, 7 }))
                .isInstanceOf(IdempotencyConflictException.class);
        conflictObserved = true;
    }

    @Then("the idempotency request is rejected as a conflict")
    public void assertConflict() {
        assertThat(conflictObserved).isTrue();
    }
}
