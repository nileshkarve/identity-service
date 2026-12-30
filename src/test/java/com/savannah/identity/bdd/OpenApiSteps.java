package com.savannah.identity.bdd;

import static org.assertj.core.api.Assertions.assertThat;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.client.RestTestClient;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;

public class OpenApiSteps {
    @Autowired RestTestClient client;
    private String document;
    private int status;

    @When("I request the OpenAPI document")
    public void requestOpenApi() {
        var response = client.get().uri("/v3/api-docs").accept(MediaType.APPLICATION_JSON).exchange();
        var result = response.returnResult(String.class);
        status = result.getStatus().value();
        document = result.getResponseBody();
    }

    @Then("the OpenAPI response contains the BDD issuer and OAuth security schemes")
    public void verifyOpenApi() {
        assertThat(status).isEqualTo(200);
        assertThat(document).contains("http://localhost:8081/bdd", "BearerAuth", "IdentityOAuth",
                "BffClientOAuth", "BasicAuth", "identity:console");
        assertThat(document).contains("/api/v1/public/password-resets", "BffClientOAuth");
    }
}
