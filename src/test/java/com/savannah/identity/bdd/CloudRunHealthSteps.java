package com.savannah.identity.bdd;

import io.cucumber.java.en.Then;
import org.springframework.test.web.servlet.client.RestTestClient;

public class CloudRunHealthSteps {
    private final RestTestClient client;

    public CloudRunHealthSteps(RestTestClient client) {
        this.client = client;
    }

    @Then("the Cloud Run health probes are available anonymously")
    public void probes() {
        client.get().uri("/actuator/health/liveness").exchange().expectStatus().isOk();
        client.get().uri("/actuator/health/readiness").exchange().expectStatus().isOk();
    }
}
