package com.savannah.identity.bdd;
import lombok.RequiredArgsConstructor;

import static org.assertj.core.api.Assertions.assertThat;

import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.client.RestTestClient;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;

@RequiredArgsConstructor
public class OpenApiSteps {
    private final RestTestClient client;



    @When("I request the OpenAPI document")
    public void requestOpenApi() {
        var response = client.get().uri("/v3/api-docs").accept(MediaType.APPLICATION_JSON).exchange();
        var result = response.returnResult(String.class);
        scenario().status = result.getStatus().value();
        scenario().document = result.getResponseBody();
    }

    @Then("the OpenAPI response contains the BDD issuer and OAuth security schemes")
    public void verifyOpenApi() {
        assertThat(scenario().status).isEqualTo(200);
        assertThat(scenario().document).contains("https://localhost:8081/bdd", "BearerAuth", "IdentityOAuth",
                "BffClientOAuth", "BasicAuth", "identity:console");
        assertThat(scenario().document).contains("/api/v1/public/password-resets", "BffClientOAuth");
    }
    private final com.savannah.identity.bdd.support.ScenarioContext context;

    private State scenario() { return context.state(State.class, State::new); }

    static class State {
        String document;
        int status;
    }
}
