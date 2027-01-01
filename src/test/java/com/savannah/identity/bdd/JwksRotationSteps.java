package com.savannah.identity.bdd;

import static com.github.tomakehurst.wiremock.client.WireMock.*;
import static org.assertj.core.api.Assertions.assertThat;

import com.github.tomakehurst.wiremock.WireMockServer;
import com.google.auth.oauth2.AccessToken;
import com.google.auth.oauth2.GoogleCredentials;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.savannah.identity.security.GoogleCloudKmsJwtSigningProvider;
import com.savannah.identity.security.TestJwtSigningProvider;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Date;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.test.web.servlet.client.RestTestClient;

public class JwksRotationSteps {
    public JwksRotationSteps(RestTestClient client, TestJwtSigningProvider bddSigningProvider, @Qualifier("kmsWireMock") WireMockServer kmsWireMock, com.savannah.identity.bdd.support.ScenarioContext context) {
        this.context = context;
        this.client = client;
        this.bddSigningProvider = bddSigningProvider;
        this.kmsWireMock = kmsWireMock;
    }

    private static final String KEY_VERSION = "projects/bdd/locations/global/keyRings/test/cryptoKeys/identity/cryptoKeyVersions/2";

    private final RestTestClient client;
    private final TestJwtSigningProvider bddSigningProvider;
    private final WireMockServer kmsWireMock;





    @Given("a token was issued by the previous signing key")
    public void issuePreviousToken() throws Exception {
        scenario().previousToken = issueTokenWithPreviousKey();
    }

    @Given("a token was issued by the previous signing key and the JWKS is cached")
    public void issueAndCacheJwks() throws Exception {
        scenario().previousToken = issueTokenWithPreviousKey();
        scenario().cachedJwks = readJwks();
    }

    @When("the public JWKS is read twice")
    public void readJwksTwice() {
        scenario().cachedJwks = readJwks();
        assertThat(readJwks()).isEqualTo(scenario().cachedJwks);
    }

    @When("KMS is unavailable for a new signature")
    public void kmsUnavailable() {
        kmsWireMock.resetAll();
        kmsWireMock.stubFor(post(urlPathMatching("/v1/.+:asymmetricSign"))
                .willReturn(aResponse().withStatus(503).withHeader("Content-Type", "application/json")
                        .withBody("{\"error\":{\"code\":503,\"message\":\"unavailable\"}}")));
        try {
            kmsSigningProvider().sign("new jwt signing input".getBytes(StandardCharsets.UTF_8));
        } catch (RuntimeException ex) {
            scenario().signingFailed = true;
        }
    }

    @Then("it contains current and previous key ids and verifies the older token locally")
    public void verifyRolloverKeys() throws Exception {
        verifyCachedKeysAndPreviousToken(scenario().cachedJwks);
    }

    @Then("signing is rejected and the older token still verifies with the cached JWKS")
    public void verifyOutageAndCachedVerification() throws Exception {
        assertThat(scenario().signingFailed).isTrue();
        verifyCachedKeysAndPreviousToken(scenario().cachedJwks);
    }

    private String readJwks() {
        var result = client.get().uri("/oauth2/jwks").exchange().returnResult(String.class);
        assertThat(result.getStatus().value()).isEqualTo(200);
        return result.getResponseBody();
    }

    private SignedJWT issueTokenWithPreviousKey() throws Exception {
        Instant now = Instant.now();
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .issuer("https://localhost:8081/bdd")
                .subject(UUID.randomUUID().toString())
                .audience("previous-key-api")
                .issueTime(Date.from(now))
                .expirationTime(Date.from(now.plusSeconds(300)))
                .jwtID(UUID.randomUUID().toString())
                .build();
        SignedJWT token = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.PS256)
                .keyID(bddSigningProvider.previousKeyId()).build(), claims);
        token.sign(new RSASSASigner(bddSigningProvider.previousPrivateKey()));
        return token;
    }

    private void verifyCachedKeysAndPreviousToken(String jwksJson) throws Exception {
        JWKSet jwks = JWKSet.parse(jwksJson);
        assertThat(jwks.getKeys().stream().map(key -> key.getKeyID()).toList())
                .contains(bddSigningProvider.keyId(), bddSigningProvider.previousKeyId());
        RSAKey previousPublicKey = (RSAKey) jwks.getKeyByKeyId(scenario().previousToken.getHeader().getKeyID());
        assertThat(scenario().previousToken.verify(new RSASSAVerifier(previousPublicKey.toRSAPublicKey()))).isTrue();
    }

    private GoogleCloudKmsJwtSigningProvider kmsSigningProvider() {
        GoogleCredentials credentials = new GoogleCredentials() {
            @Override
            public AccessToken refreshAccessToken() {
                return new AccessToken("bdd-kms-token", new Date(System.currentTimeMillis() + 60_000));
            }
        };
        return new GoogleCloudKmsJwtSigningProvider("http://127.0.0.1:9562", KEY_VERSION, "", credentials);
    }
    private final com.savannah.identity.bdd.support.ScenarioContext context;

    private State scenario() { return context.state(State.class, State::new); }

    static class State {
        SignedJWT previousToken;
        String cachedJwks;
        boolean signingFailed;
    }
}
