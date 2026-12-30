package com.savannah.identity.bdd;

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
import org.springframework.beans.factory.annotation.Autowired;

public class IdempotencyLeaseSteps {
    @Autowired IdempotencyCoordinator coordinator;
    @Autowired IdempotencyRecordRepository records;
    @Autowired ApplicationRepository applications;
    private UUID applicationId;
    private String clientId;
    private String key;
    private byte[] hash;
    private IdempotencyCoordinator.Decision decision;

    @Given("an idempotency request has an expired in-progress lease")
    public void expiredLease() {
        String code="LEASE_"+UUID.randomUUID().toString().replace("-", "").substring(0, 10).toUpperCase();
        applicationId=applications.saveAndFlush(new Application(code,code, "https://" + code.toLowerCase(java.util.Locale.ROOT) + ".savannah.test/login",
                "https://" + code.toLowerCase(java.util.Locale.ROOT) + ".savannah.test/activate", "https://" + code.toLowerCase(java.util.Locale.ROOT) + ".savannah.test/reset-password")).getId();
        clientId="lease-client-"+UUID.randomUUID();
        key=UUID.randomUUID().toString();
        hash=new byte[32];
        java.util.Arrays.fill(hash,(byte)7);
        records.saveAndFlush(new IdempotencyRecord(applicationId,clientId,"LEASE_TEST",key,hash,Instant.now().minusSeconds(5)));
    }

    @When("the same request retries after lease expiry")
    public void retryExpiredLease() {
        decision=coordinator.begin(applicationId,clientId,"LEASE_TEST",key,hash);
    }

    @Then("the request acquires a fresh lease for crash recovery")
    public void acquiredFreshLease() {
        assertThat(decision.kind()).isEqualTo(IdempotencyCoordinator.Kind.ACQUIRED);
        assertThat(records.findById(decision.recordId()).orElseThrow().getLeaseUntil()).isAfter(Instant.now());
    }

    @Given("a request is already executing under an active idempotency lease")
    public void activeLease() {
        expiredLease();
        decision=coordinator.begin(applicationId,clientId,"LEASE_TEST",key,hash);
        assertThat(decision.kind()).isEqualTo(IdempotencyCoordinator.Kind.ACQUIRED);
    }

    @When("a concurrent retry arrives with the same fingerprint")
    public void concurrentRetry() {
        decision=coordinator.begin(applicationId,clientId,"LEASE_TEST",key,hash);
    }

    @Then("the concurrent retry is told the request is in progress")
    public void inProgress() { assertThat(decision.kind()).isEqualTo(IdempotencyCoordinator.Kind.IN_PROGRESS);
    }
}
