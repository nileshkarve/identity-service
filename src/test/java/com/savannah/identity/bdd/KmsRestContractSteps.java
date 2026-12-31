package com.savannah.identity.bdd;

import static com.github.tomakehurst.wiremock.client.WireMock.*;
import static com.github.tomakehurst.wiremock.client.WireMock.equalTo;
import static org.assertj.core.api.Assertions.assertThat;

import com.github.tomakehurst.wiremock.WireMockServer;
import com.savannah.identity.bdd.support.BddFixtures;
import com.savannah.identity.security.GoogleCloudKmsJwtSigningProvider;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.nio.charset.StandardCharsets;
import org.springframework.beans.factory.annotation.Qualifier;

public class KmsRestContractSteps {
    public KmsRestContractSteps(@Qualifier("kmsWireMock") WireMockServer kmsWireMock, BddFixtures fixtures, com.savannah.identity.bdd.support.ScenarioContext context) {
        this.context = context;
        this.kmsWireMock = kmsWireMock;
        this.fixtures = fixtures;
    }

    private static final String KEY_VERSION = "projects/bdd/locations/global/keyRings/test/cryptoKeys/identity/cryptoKeyVersions/1";

    private final WireMockServer kmsWireMock;
    private final BddFixtures fixtures;



    @Given("KMS returns a valid RSA public key and signature")
    public void stubValidResponses() {
        resetKms();
        kmsWireMock.stubFor(get(urlPathMatching("/v1/.+:publicKey"))
                .willReturn(okJson(resource("wiremock/kms/publicKey.json"))));
        kmsWireMock.stubFor(post(urlPathMatching("/v1/.+:asymmetricSign"))
                .willReturn(okJson(resource("wiremock/kms/asymmetricSign.json"))));
        scenario().provider = newProvider();
    }

    @Given("KMS returns a 503 signing error")
    public void stubUnavailable() {
        resetKms();
        kmsWireMock.stubFor(post(urlPathMatching("/v1/.+:asymmetricSign"))
                .willReturn(aResponse().withStatus(503).withHeader("Content-Type", "application/json")
                        .withBody(resource("wiremock/kms/503.json"))));
        scenario().provider = newProvider();
    }

    @Given("KMS returns a malformed public key")
    public void stubMalformedPublicKey() {
        resetKms();
        kmsWireMock.stubFor(get(urlPathMatching("/v1/.+:publicKey"))
                .willReturn(okJson(resource("wiremock/kms/malformed-public-key.json"))));
        scenario().provider = newProvider();
    }

    @Given("KMS returns a malformed signature")
    public void stubMalformedSignature() {
        resetKms();
        kmsWireMock.stubFor(post(urlPathMatching("/v1/.+:asymmetricSign"))
                .willReturn(okJson(resource("wiremock/kms/malformed-response.json"))));
        scenario().provider = newProvider();
    }

    @Given("KMS delays its response beyond the client timeout")
    public void stubTimeout() {
        resetKms();
        kmsWireMock.stubFor(post(urlPathMatching("/v1/.+:asymmetricSign"))
                .willReturn(aResponse().withFixedDelay(5000)
                        .withBody(resource("wiremock/kms/timeout.json"))));
        scenario().provider = newProvider();
    }

    @When("the KMS provider loads the key twice and signs a payload")
    public void loadKeyAndSign() {
        assertThat(scenario().provider.publicKey()).isNotNull();
        assertThat(scenario().provider.publicKey()).isNotNull();
        assertThat(scenario().provider.sign("bdd signing payload".getBytes(StandardCharsets.UTF_8))).hasSize(384);
    }

    @When("the KMS provider attempts to sign a payload")
    public void signAndCaptureFailure() {
        try {
            scenario().provider.sign("bdd signing payload".getBytes(StandardCharsets.UTF_8));
        } catch (RuntimeException ex) {
            scenario().failure = ex;
        }
    }

    @When("the KMS provider loads the public key")
    public void loadAndCaptureFailure() {
        try {
            scenario().provider.publicKey();
        } catch (RuntimeException ex) {
            scenario().failure = ex;
        }
    }

    @Then("the public key is fetched once and the signing request contains a SHA-256 digest")
    public void verifyRestContract() throws Exception {
        kmsWireMock.verify(1, getRequestedFor(urlPathMatching("/v1/.+:publicKey"))
                .withHeader("Authorization", equalTo("Bearer bdd-kms-token")));
        kmsWireMock.verify(1, postRequestedFor(urlPathMatching("/v1/.+:asymmetricSign"))
                .withHeader("Authorization", equalTo("Bearer bdd-kms-token"))
                .withRequestBody(matchingJsonPath("$.digest.sha256")));
        assertThat(kmsWireMock.getAllServeEvents().stream().map(event -> event.getRequest().getUrl()))
                .contains("/v1/" + KEY_VERSION + ":asymmetricSign");
    }

    @Then("KMS signing fails")
    public void signingFailed() { assertThat(scenario().failure).isNotNull();
    }

    @Then("the malformed successful KMS response is not retried")
    public void malformedSuccessIsNotRetried() {
        assertThat(scenario().failure).as("KMS signing failure: %s", scenario().failure).isNotNull();
        long matchingRequests = kmsWireMock.countRequestsMatching(
                postRequestedFor(urlEqualTo("/v1/" + KEY_VERSION + ":asymmetricSign")).build()).getCount();
        assertThat(matchingRequests).as("KMS signing failure: %s", scenario().failure).isEqualTo(1);
        assertThat(kmsWireMock.getAllServeEvents()).hasSize(1);
    }

    @Then("KMS public-key loading fails")
    public void publicKeyFailed() { assertThat(scenario().failure).isNotNull();
    }

    private void resetKms() {
        kmsWireMock.resetAll();
        scenario().failure = null;
    }

    private GoogleCloudKmsJwtSigningProvider newProvider() {
        return fixtures.createKmsProvider();
    }

    private static String resource(String path) {
        try (var input = KmsRestContractSteps.class.getClassLoader().getResourceAsStream(path)) {
            if (input == null) throw new IllegalStateException("Missing WireMock fixture: " + path);
            return new String(input.readAllBytes(), StandardCharsets.UTF_8);
        } catch (java.io.IOException ex) {
            throw new IllegalStateException("Could not read WireMock fixture: " + path, ex);
        }
    }
    private final com.savannah.identity.bdd.support.ScenarioContext context;

    private State scenario() { return context.state(State.class, State::new); }

    static class State {
        GoogleCloudKmsJwtSigningProvider provider;
        Throwable failure;
    }
}



