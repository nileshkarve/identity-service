package com.savannah.identity.bdd;

import static org.assertj.core.api.Assertions.assertThat;
import static com.github.tomakehurst.wiremock.client.WireMock.*;

import com.github.tomakehurst.wiremock.WireMockServer;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.savannah.identity.entity.*;
import com.savannah.identity.repository.*;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.test.web.servlet.client.RestTestClient;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/** Exercises Spring Security's real authorization-code callback using only local WireMock endpoints. */
public class GoogleOidcHttpFlowSteps {
    private static final Logger LOGGER = LoggerFactory.getLogger(GoogleOidcHttpFlowSteps.class);
    private static final String ISSUER = "http://localhost:9561";
    private static final String CLIENT_ID = "identity-google-local";
    private static final String SUBJECT = "google-bdd-subject";
    private static final RSAKey GOOGLE_TEST_KEY = createSigningKey("bdd-google-key");
    @Autowired @Qualifier("googleOidcWireMock") WireMockServer googleServer;
    @Autowired ApplicationRepository applications;
    @Autowired ApplicationOauthClientRepository clients;
    @Autowired IdentityUserRepository users;
    @Autowired ApplicationAccountRepository accounts;
    @Autowired ApplicationAccountAuthMethodRepository methods;
    @Autowired com.savannah.identity.bdd.support.RecordingJavaMailSender mail;
    @Autowired RestTestClient client;

    private org.springframework.test.web.servlet.client.EntityExchangeResult<String> callback;
    private String browserCookies;
    private String applicationCode;
    private String email;
    private String failureMode = "none";

    @Given("Google OAuth is configured for an enabled Savannah application")
    public void configuredApplication() {
        failureMode = "none";
        email = "google-http-flow-" + UUID.randomUUID() + "@identity.test";
        var existingClient = clients.findByClientId(CLIENT_ID);
        Application app;
        if (existingClient.isPresent()) {
            app = applications.findById(existingClient.orElseThrow().getApplicationId()).orElseThrow();
            applicationCode = app.getCode();
        } else {
            applicationCode = "GOOGLE_" + UUID.randomUUID().toString().replace("-", "").substring(0, 10).toUpperCase();
            app = new Application(applicationCode, applicationCode);
            app.setGoogleOidcEnabled(true);
            app = applications.saveAndFlush(app);
            clients.saveAndFlush(new ApplicationOauthClient(app.getId(), CLIENT_ID, "OIDC", "openid,email,profile"));
        }
        mail.clear();
        googleServer.resetAll();
        googleServer.stubFor(get(urlEqualTo("/.well-known/openid-configuration"))
                .willReturn(okJson(resource("wiremock/google/openid-configuration.json"))));
        googleServer.stubFor(get(urlEqualTo("/userinfo")).willReturn(okJson("{\"sub\":\"" + SUBJECT
                + "\",\"email\":\"" + email + "\",\"email_verified\":true,\"name\":\"Google BDD User\"}")));
        LOGGER.info("Google OIDC scenario stubs configured: discovery and userinfo");
    }

    @Given("Google OAuth is configured to return an ID token with an invalid signature")
    public void invalidSignatureFlow() { configuredApplication();
     failureMode = "signature";
    }

    @Given("Google OAuth is configured to return an ID token with an incorrect nonce")
    public void incorrectNonceFlow() { configuredApplication();
     failureMode = "nonce";
    }

    @Given("Google OAuth is configured with a mismatched callback state")
    public void mismatchedStateFlow() { configuredApplication();
     failureMode = "state";
    }

    @When("the browser completes Google's authorization-code login")
    public void completeAuthorizationCodeLogin() throws Exception {
        var redirect = client.get().uri("/oauth2/authorization/google?app={app}", applicationCode).exchange().returnResult(String.class);
        assertThat(redirect.getStatus().value()).isBetween(300, 399);
        browserCookies = String.join("; ", redirect.getResponseHeaders().get("Set-Cookie").stream()
                .map(value -> value.split(";", 2)[0]).toList());
        Map<String, String> authorization = query(URI.create(redirect.getResponseHeaders().getFirst("Location")));
        String nonce = authorization.get("nonce");
        String state = authorization.get("state");
        assertThat(nonce).isNotBlank();
        assertThat(state).isNotBlank();

        RSAKey key = GOOGLE_TEST_KEY;
        googleServer.stubFor(get(urlEqualTo("/jwks"))
                .willReturn(okJson(new JWKSet(key.toPublicJWK()).toString())));
        SignedJWT idToken = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256)
                .keyID(key.getKeyID()).build(), new JWTClaimsSet.Builder()
                .issuer(ISSUER).subject(SUBJECT).audience(CLIENT_ID)
                .issueTime(new Date()).expirationTime(Date.from(Instant.now().plusSeconds(300)))
                .claim("nonce", "nonce".equals(failureMode) ? nonce + "-mismatch" : nonce)
                .claim("email", email).claim("email_verified", true)
                .claim("name", "Google BDD User").build());
        idToken.sign(new RSASSASigner("signature".equals(failureMode)
                ? new RSAKeyGenerator(2048).keyID("wrong-bdd-google-key").generate() : key));
        String tokenBody = "{\"access_token\":\"wiremock-access-token\",\"token_type\":\"Bearer\","
                + "\"expires_in\":300,\"scope\":\"openid profile email\",\"id_token\":\""
                + idToken.serialize() + "\"}";
        googleServer.stubFor(post(urlEqualTo("/token")).willReturn(okJson(tokenBody)));
        LOGGER.info("Google OIDC scenario stubs configured: signed token and matching JWKS");

        String callbackState = "state".equals(failureMode) ? state + "-mismatch" : state;
        callback = client.get()
                .uri("/login/oauth2/code/google?code=valid-bdd-code&state={state}", callbackState)
                .header("Cookie", browserCookies).exchange().returnResult(String.class);
    }

    @Then("the OAuth callback creates an active account without sending activation mail")
    public void verifyAccount() {
        assertThat(callback.getStatus().value())
                .as("callback location: %s; response body: %s",
                        callback.getResponseHeaders().getFirst("Location"), callback.getResponseBody())
                .isEqualTo(204);
        IdentityUser user = users.findByEmail(email).orElseThrow();
        Application app = applications.findByCode(applicationCode).orElseThrow();
        ApplicationAccount account = accounts.findByIdentityUserIdAndApplicationId(user.getId(), app.getId()).orElseThrow();
        assertThat(account.getStatus()).isEqualTo(ApplicationAccountStatus.ACTIVE);
        assertThat(methods.findByApplicationAccountIdAndMethodType(account.getId(), "GOOGLE_OIDC")
                .orElseThrow().getStatus()).isEqualTo(EntityStatus.ACTIVE);
        assertThat(mail.activationEmailSent()).isFalse();
        assertThat(googleServer.getAllServeEvents()).anyMatch(event -> event.getRequest().getUrl().equals("/token"));
        assertThat(googleServer.getAllServeEvents()).anyMatch(event -> event.getRequest().getUrl().equals("/jwks"));
        assertThat(googleServer.getAllServeEvents()).anyMatch(event -> event.getRequest().getUrl().equals("/userinfo"));
    }

    @Then("the OAuth callback rejects the provider response without creating an identity")
    public void verifyProviderResponseRejected() {
        assertThat(callback.getStatus().value()).isNotEqualTo(204);
        assertThat(users.findByEmail(email)).isEmpty();
    }

    private static Map<String, String> query(URI uri) {
        Map<String, String> values = new HashMap<>();
        for (String pair : uri.getRawQuery().split("&")) {
            String[] parts = pair.split("=", 2);
            values.put(URLDecoder.decode(parts[0], StandardCharsets.UTF_8),
                    parts.length == 1 ? "" : URLDecoder.decode(parts[1], StandardCharsets.UTF_8));
        }
        return values;
    }

    private static RSAKey createSigningKey(String keyId) {
        try {
            return new RSAKeyGenerator(2048).keyID(keyId).generate();
        } catch (com.nimbusds.jose.JOSEException ex) {
            throw new ExceptionInInitializerError(ex);
        }
    }

    private static String resource(String path) {
        try (var input = GoogleOidcHttpFlowSteps.class.getClassLoader().getResourceAsStream(path)) {
            if (input == null) throw new IllegalStateException("Missing fixture " + path);
            return new String(input.readAllBytes(), StandardCharsets.UTF_8);
        } catch (java.io.IOException ex) {
            throw new IllegalStateException(ex);
        }
    }
}

