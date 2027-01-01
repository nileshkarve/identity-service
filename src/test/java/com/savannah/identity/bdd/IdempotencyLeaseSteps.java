package com.savannah.identity.bdd;
import lombok.RequiredArgsConstructor;

import static org.assertj.core.api.Assertions.assertThat;
import com.savannah.identity.entity.Application;
import com.savannah.identity.entity.IdempotencyRecord;
import com.savannah.identity.repository.ApplicationRepository;
import com.savannah.identity.repository.IdempotencyRecordRepository;
import com.savannah.identity.service.IdempotencyCoordinator;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.time.Instant;
import java.util.UUID;

@RequiredArgsConstructor
public class IdempotencyLeaseSteps {
    private final IdempotencyCoordinator coordinator;
    private final IdempotencyRecordRepository records;
    private final ApplicationRepository applications;






    @Given("an idempotency request has an expired in-progress lease")
    public void expiredLease() {
        String code="LEASE_"+UUID.randomUUID().toString().replace("-", "").substring(0, 10).toUpperCase();
        scenario().applicationId=applications.saveAndFlush(new Application(code,code, "https://" + code.toLowerCase(java.util.Locale.ROOT) + ".savannah.test/login",
                "https://" + code.toLowerCase(java.util.Locale.ROOT) + ".savannah.test/activate", "https://" + code.toLowerCase(java.util.Locale.ROOT) + ".savannah.test/reset-password")).getId();
        scenario().clientId="lease-client-"+UUID.randomUUID();
        scenario().key=UUID.randomUUID().toString();
        scenario().hash=new byte[32];
        java.util.Arrays.fill(scenario().hash,(byte)7);
        records.saveAndFlush(new IdempotencyRecord(scenario().applicationId,scenario().clientId,"LEASE_TEST",scenario().key,scenario().hash,Instant.now().minusSeconds(5)));
    }

    @When("the same request retries after lease expiry")
    public void retryExpiredLease() {
        scenario().decision=coordinator.begin(scenario().applicationId,scenario().clientId,"LEASE_TEST",scenario().key,scenario().hash);
    }

    @Then("the request acquires a fresh lease for crash recovery")
    public void acquiredFreshLease() {
        assertThat(scenario().decision.kind()).isEqualTo(IdempotencyCoordinator.Kind.ACQUIRED);
        assertThat(records.findById(scenario().decision.recordId()).orElseThrow().getLeaseUntil()).isAfter(Instant.now());
    }

    @Given("a request is already executing under an active idempotency lease")
    public void activeLease() {
        expiredLease();
        scenario().decision=coordinator.begin(scenario().applicationId,scenario().clientId,"LEASE_TEST",scenario().key,scenario().hash);
        assertThat(scenario().decision.kind()).isEqualTo(IdempotencyCoordinator.Kind.ACQUIRED);
    }

    @When("a concurrent retry arrives with the same fingerprint")
    public void concurrentRetry() {
        scenario().decision=coordinator.begin(scenario().applicationId,scenario().clientId,"LEASE_TEST",scenario().key,scenario().hash);
    }

    @Then("the concurrent retry is told the request is in progress")
    public void inProgress() { assertThat(scenario().decision.kind()).isEqualTo(IdempotencyCoordinator.Kind.IN_PROGRESS);
    }
    private final com.savannah.identity.bdd.support.ScenarioContext context;

    private State scenario() { return context.state(State.class, State::new); }

    @Then("a former lease owner cannot complete or fail the renewed request")
    public void rejectStaleOwner() {
        var lease = scenario().decision;
        var stale = IdempotencyCoordinator.Decision.acquired(lease.recordId(), lease.fence() - 1);
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> coordinator.complete(stale, 202, "obsolete"))
                .isInstanceOf(com.savannah.identity.service.IdempotencyConflictException.class);
        coordinator.fail(stale);
        coordinator.complete(lease, 202, "accepted");
        coordinator.fail(lease);
        concurrentRetry();
        assertThat(scenario().decision.kind()).isEqualTo(IdempotencyCoordinator.Kind.REPLAY);
        assertThat(scenario().decision.responseBody()).isEqualTo("accepted");
    }

    static class State {
        byte[] hash;
        UUID applicationId;
        String clientId;
        String key;
        IdempotencyCoordinator.Decision decision;
    }
}
