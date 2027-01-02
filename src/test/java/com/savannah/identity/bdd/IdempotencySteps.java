package com.savannah.identity.bdd;
import lombok.RequiredArgsConstructor;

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

@RequiredArgsConstructor
public class IdempotencySteps {

    private final IdempotencyCoordinator coordinator;







    private final ApplicationRepository applications;

    @Given("a fresh idempotency scope")
    public void freshScope() {
        String code = "IDEM_" + UUID.randomUUID().toString().replace("-", "").substring(0, 10).toUpperCase();
        scenario().applicationId = applications.saveAndFlush(new Application(code, code, "https://" + code.toLowerCase(java.util.Locale.ROOT) + ".savannah.test/login",
                "https://" + code.toLowerCase(java.util.Locale.ROOT) + ".savannah.test/activate", "https://" + code.toLowerCase(java.util.Locale.ROOT) + ".savannah.test/reset-password")).getId();
        scenario().clientId = "bdd-client-" + UUID.randomUUID();
        scenario().key = UUID.randomUUID().toString();
        scenario().fingerprint = new byte[32];
        java.util.Arrays.fill(scenario().fingerprint, (byte) 1);
        scenario().replay = null;
        scenario().conflictObserved = false;
    }

    @When("the request is completed and retried with the same fingerprint")
    public void completeAndRetry() {
        IdempotencyCoordinator.Decision first =
                coordinator.begin(scenario().applicationId, scenario().clientId, "BDD_OPERATION", scenario().key, scenario().fingerprint);
        assertThat(first.kind()).isEqualTo(IdempotencyCoordinator.Kind.ACQUIRED);
        coordinator.complete(first.recordId(), 202, "{\"accepted\":true}");
        scenario().replay = coordinator.begin(scenario().applicationId, scenario().clientId, "BDD_OPERATION", scenario().key, scenario().fingerprint);
    }

    @Then("the original response is replayed without executing the operation again")
    public void assertReplay() {
        assertThat(scenario().replay.kind()).isEqualTo(IdempotencyCoordinator.Kind.REPLAY);
        assertThat(scenario().replay.responseStatus()).isEqualTo(202);
        assertThat(scenario().replay.responseBody()).isEqualTo("{\"accepted\":true}");
    }

    @When("the same key is submitted with a different fingerprint")
    public void submitDifferentFingerprint() {
        coordinator.begin(scenario().applicationId, scenario().clientId, "BDD_OPERATION", scenario().key, scenario().fingerprint);
        assertThatThrownBy(() -> coordinator.begin(
                scenario().applicationId, scenario().clientId, "BDD_OPERATION", scenario().key, new byte[] { 9, 8, 7 }))
                .isInstanceOf(IdempotencyConflictException.class);
        scenario().conflictObserved = true;
    }

    @Then("the idempotency request is rejected as a conflict")
    public void assertConflict() {
        assertThat(scenario().conflictObserved).isTrue();
    }
    private final com.savannah.identity.bdd.support.ScenarioContext context;

    private State scenario() { return context.state(State.class, State::new); }

    static class State {
        byte[] fingerprint;
        UUID applicationId;
        String clientId;
        String key;
        IdempotencyCoordinator.Decision replay;
        boolean conflictObserved;
    }
}
