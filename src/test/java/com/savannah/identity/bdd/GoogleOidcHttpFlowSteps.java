package com.savannah.identity.bdd;

import static org.assertj.core.api.Assertions.assertThat;
import static com.github.tomakehurst.wiremock.client.WireMock.*;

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
import com.savannah.identity.security.ApplicationContextCookie;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import lombok.extern.slf4j.Slf4j;

/** Exercises Spring Security's real authorization-code callback using only local WireMock endpoints. */
@Slf4j
public class GoogleOidcHttpFlowSteps {
    private final com.savannah.identity.bdd.support.GoogleOidcHttpFlowStepsDependencies.Group0 group0;
    private final com.savannah.identity.bdd.support.GoogleOidcHttpFlowStepsDependencies.Group1 group1;
    private final com.savannah.identity.bdd.support.GoogleOidcHttpFlowStepsDependencies.Group2 group2;
    public GoogleOidcHttpFlowSteps(com.savannah.identity.bdd.support.GoogleOidcHttpFlowStepsDependencies.Group0 group0, com.savannah.identity.bdd.support.GoogleOidcHttpFlowStepsDependencies.Group1 group1, com.savannah.identity.bdd.support.GoogleOidcHttpFlowStepsDependencies.Group2 group2) {
        this.context = group0.context();
        this.group0 = group0;
        this.group1 = group1;
        this.group2 = group2;
    }

    private static final String ISSUER = "http://localhost:9561";
    private static final String CLIENT_ID = "identity-google-local";
    private static final String SUBJECT = "google-bdd-subject";

    private static final RSAKey GOOGLE_TEST_KEY = createSigningKey("bdd-google-key");











    @Given("Google OAuth is configured for an enabled Savannah application")
    public void configuredApplication() {
        scenario().failureMode = "none";
        scenario().subject = "google-bdd-subject-" + UUID.randomUUID();
        scenario().fullContinuation = false;
        scenario().continuationCookie = null;
        scenario().email = "google-http-flow-" + UUID.randomUUID() + "@identity.test";
        ensureGoogleApplication();
        group1.mail().clear();
        group0.googleServer().resetAll();
        group0.googleServer().stubFor(get(urlEqualTo("/.well-known/openid-configuration"))
                .willReturn(okJson(resource("wiremock/google/openid-configuration.json"))));
        group0.googleServer().stubFor(get(urlEqualTo("/userinfo")).willReturn(okJson("{\"sub\":\"" + scenario().subject
                + "\",\"email\":\"" + scenario().email + "\",\"email_verified\":true,\"name\":\"Google BDD User\"}")));
        log.info("Google OIDC scenario stubs configured: discovery and userinfo");
    }

    private void ensureGoogleApplication() {
        var existingClient = group0.clients().findByClientId(CLIENT_ID);
        Application app;
        if (existingClient.isPresent()) {
            app = group0.applications().findById(existingClient.orElseThrow().getApplicationId()).orElseThrow();
            scenario().applicationCode = app.getCode();
        } else {
            scenario().applicationCode = "GOOGLE_" + UUID.randomUUID().toString().replace("-", "").substring(0, 10).toUpperCase();
            app = new Application(scenario().applicationCode, scenario().applicationCode, com.savannah.identity.bdd.support.BddFixtures.appUrl(scenario().applicationCode, "login"),
                    com.savannah.identity.bdd.support.BddFixtures.appUrl(scenario().applicationCode, "activate"), com.savannah.identity.bdd.support.BddFixtures.appUrl(scenario().applicationCode, "reset-password"));
            app.setGoogleOidcEnabled(true);
            app = group0.applications().saveAndFlush(app);
            group0.clients().saveAndFlush(new ApplicationOauthClient(app.getId(), CLIENT_ID, "OIDC", "openid,email,profile"));
        }
    }

    @Given("Google OAuth is configured to return an ID token with an invalid signature")
    public void invalidSignatureFlow() { configuredApplication();
     scenario().failureMode = "signature";
    }

    @Given("Google OAuth is configured to return an ID token with an incorrect nonce")
    public void incorrectNonceFlow() { configuredApplication();
     scenario().failureMode = "nonce";
    }

    @Given("Google OAuth is configured with a mismatched callback state")
    public void mismatchedStateFlow() { configuredApplication();
     scenario().failureMode = "state";
    }

    @When("the browser completes Google's authorization-code login")
    public void completeAuthorizationCodeLogin() throws Exception {
        beginAuthorization();
        stubSignedToken(scenario().nonce);
        String state = scenario().authorizationState;
        String browserCookies = scenario().browserCookies;
        String callbackState = "state".equals(scenario().failureMode) ? state + "-mismatch" : state;
        if (scenario().continuationCookie != null) browserCookies += "; " + scenario().continuationCookie;
        scenario().callback = group1.client().get()
                .uri("/login/oauth2/code/google?code=valid-bdd-code&state={state}", callbackState)
                .header("Cookie", browserCookies).exchange().returnResult(String.class);
    }

    private void beginAuthorization() {
        var redirect = group1.client().get().uri("/oauth2/authorization/google?app={app}", scenario().applicationCode).exchange().returnResult(String.class);
        assertThat(redirect.getStatus().value()).isBetween(300, 399);
        List<String> cookieStrings = redirect.getResponseHeaders().get("Set-Cookie");
        assert cookieStrings != null;
        scenario().browserCookies = String.join("; ", cookieStrings.stream()
                .map(value -> value.split(";", 2)[0]).toList());
        String location = redirect.getResponseHeaders().getFirst("Location");
        assert location != null;
        Map<String, String> authorization = query(URI.create(location));
        scenario().nonce = authorization.get("nonce");
        scenario().authorizationState = authorization.get("state");
        assertThat(scenario().nonce).isNotBlank();
        assertThat(scenario().authorizationState).isNotBlank();

    }

    private void stubSignedToken(String nonce) throws Exception {
        RSAKey key = GOOGLE_TEST_KEY;
        group0.googleServer().stubFor(get(urlEqualTo("/jwks"))
                .willReturn(okJson(new JWKSet(key.toPublicJWK()).toString())));
        SignedJWT idToken = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256)
                .keyID(key.getKeyID()).build(), new JWTClaimsSet.Builder()
                .issuer(ISSUER).subject(scenario().subject).audience(CLIENT_ID)
                .issueTime(new Date()).expirationTime(Date.from(Instant.now().plusSeconds(300)))
                .claim("nonce", "nonce".equals(scenario().failureMode) ? nonce + "-mismatch" : nonce)
                .claim("email", scenario().email).claim("email_verified", !"unverified".equals(scenario().failureMode))
                .claim("name", "Google BDD User").build());
        idToken.sign(new RSASSASigner("signature".equals(scenario().failureMode)
                ? new RSAKeyGenerator(2048).keyID("wrong-bdd-google-key").generate() : key));
        stubTokenResponse(idToken);
    }

    private void stubTokenResponse(SignedJWT idToken) {
        String tokenBody = "{\"access_token\":\"wiremock-access-token\",\"token_type\":\"Bearer\","
                + "\"expires_in\":300,\"scope\":\"openid profile email\",\"id_token\":\""
                + idToken.serialize() + "\"}";
        group0.googleServer().stubFor(post(urlEqualTo("/token")).willReturn(okJson(tokenBody)));
        log.info("Google OIDC scenario stubs configured: signed token and matching JWKS");

    }

    @Then("the OAuth callback creates an active account without sending activation mail")
    public void verifyAccount() {
        assertThat(scenario().callback.getStatus().value())
                .as("callback location: %s; response body: %s",
                        scenario().callback.getResponseHeaders().getFirst("Location"), scenario().callback.getResponseBody())
                .isEqualTo(302);
        IdentityUser user = group0.users().findByEmail(scenario().email).orElseThrow();
        Application app = group0.applications().findByCode(scenario().applicationCode).orElseThrow();
        ApplicationAccount account = group0.accounts().findByIdentityUserIdAndApplicationId(user.getId(), app.getId()).orElseThrow();
        assertThat(account.getStatus()).isEqualTo(ApplicationAccountStatus.ACTIVE);
        assertThat(group0.methods().findByApplicationAccountIdAndMethodType(account.getId(), "GOOGLE_OIDC")
                .orElseThrow().getStatus()).isEqualTo(EntityStatus.ACTIVE);
        assertThat(group1.mail().activationEmailSent()).isFalse();
        assertThat(group0.googleServer().getAllServeEvents()).anyMatch(event -> event.getRequest().getUrl().equals("/token"));
        assertThat(group0.googleServer().getAllServeEvents()).anyMatch(event -> event.getRequest().getUrl().equals("/jwks"));
        assertThat(group0.googleServer().getAllServeEvents()).anyMatch(event -> event.getRequest().getUrl().equals("/userinfo"));
    }

    @Then("the OAuth callback rejects the provider response without creating an identity")
    public void verifyProviderResponseRejected() {
        assertThat(scenario().callback.getStatus().value()).isNotEqualTo(204);
        assertThat(group0.users().findByEmail(scenario().email)).isEmpty();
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

    @Given("Google OAuth has a browser authorization continuation")
    public void fullContinuationSetup() {
        configuredApplication();
        scenario().fullContinuation = true;
        fullContinuationSetupDetails0();
    }
    private void fullContinuationSetupDetails0() {
        String suffix = UUID.randomUUID().toString();
        scenario().authorizationClient = "continuation-" + suffix;
        scenario().redirectUri = "https://bff.savannah.test/callback";
        var app = group0.applications().findByCode(scenario().applicationCode).orElseThrow();
        group2.applicationService().createClientRegistration(app.getCode(), scenario().authorizationClient, "CONFIDENTIAL_BFF", "openid", scenario().redirectUri);
        scenario().originalState = "state-" + suffix;
        var first = group1.client().get().uri("/oauth2/authorize?response_type=code&client_id={id}&redirect_uri={redirect}&scope=openid&code_challenge={challenge}&code_challenge_method=S256&state={state}",
                scenario().authorizationClient, scenario().redirectUri, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-abcdef", scenario().originalState)
                .header("Accept", "text/html").exchange().returnResult(String.class);
        assertThat(first.getStatus().value()).isEqualTo(302);
        assertThat(first.getResponseHeaders().getFirst("Location")).isEqualTo(app.getLoginUrl());
        String raw = first.getResponseHeaders().get("Set-Cookie").stream()
                .filter(c -> c.startsWith("APPCTX_CONT_" + scenario().applicationCode + "=")).findFirst().orElseThrow();
        assertThat(raw).contains("HttpOnly", "Path=/bdd");
        scenario().continuationCookie = raw.split(";", 2)[0];

    }


    @Given("Google OAuth receives a {string} continuation")
    public void invalidContinuation(String mode) {
        fullContinuationSetup();
        configureInvalidCookie(mode);
    }

    private void configureInvalidCookie(String mode) {
        String original = scenario().continuationCookie;
        if ("tampered".equals(mode)) {
            scenario().continuationCookie = original.substring(0, original.length() - 1) + "x";
        } else if ("other-application".equals(mode)) {
            var request = new org.springframework.mock.web.MockHttpServletRequest();
            request.setContextPath("/bdd");
            var response = new org.springframework.mock.web.MockHttpServletResponse();
            group2.continuations().save(request, response, "OTHER_APP", "client_id=other");
            scenario().continuationCookie = response.getHeader("Set-Cookie").split(";", 2)[0]
                    .replace("APPCTX_CONT_OTHER_APP=", "APPCTX_CONT_" + scenario().applicationCode + "=");
        } else if ("expired".equals(mode)) {
            expireContinuation(original);
        }
    }

    private void expireContinuation(String original) {
            String value = original.split("=", 2)[1];
            String[] parts = value.split("\\.", 2);
            String payload = new String(java.util.Base64.getUrlDecoder().decode(parts[0]), StandardCharsets.UTF_8);
            String[] lines = payload.split("\n", 3);
            String encoded = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(
                    (lines[0] + "\n1\n" + lines[2]).getBytes(StandardCharsets.UTF_8));
            byte[] key = java.util.Base64.getDecoder().decode(group2.environment().getRequiredProperty("identity.app-session.hmac-key"));
            scenario().continuationCookie = original.split("=", 2)[0] + "=" + encoded + "." +
                    com.savannah.identity.util.CryptoUtils.hmacSha256Base64Url(key, encoded);
    }

    @Given("Google OAuth returns an unverified email")
    public void unverifiedEmail() { fullContinuationSetup(); scenario().failureMode = "unverified"; }

    @Given("Google OAuth matches an unlinked password account")
    public void collision() {
        fullContinuationSetup();
        var app = group0.applications().findByCode(scenario().applicationCode).orElseThrow();
        var owner = group0.users().saveAndFlush(new IdentityUser(scenario().email, "Password Owner", null));
        var account = group0.accounts().saveAndFlush(new ApplicationAccount(owner.getId(), app.getId(), ApplicationAccountStatus.ACTIVE, Instant.now()));
        group0.methods().saveAndFlush(new ApplicationAccountAuthMethod(account.getId(), "PASSWORD", EntityStatus.ACTIVE));
        group1.credentials().saveAndFlush(new ApplicationPasswordCredential(account.getId(),
                group1.encoder().encode("Existing-Password-123"), Instant.now()));
    }

    @Given("Google OAuth returns an invalid token signature with continuation")
    public void invalidSignatureContinuation() { fullContinuationSetup(); scenario().failureMode = "signature"; }

    @Then("the Google callback resumes the original authorization request")
    public void continuationRoundTrip() {
        String location = scenario().callback.getResponseHeaders().getFirst("Location");
        assertThat(location).isNotNull().startsWith("/bdd/oauth2/authorize?");
        URI resumedUri = location.startsWith("http")
                ? URI.create(location)
                : URI.create("https://localhost:" + group2.environment().getProperty("local.server.port") + location);
        continuationRoundTripPart0(resumedUri);
    }
    private void continuationRoundTripPart0(URI resumedUri) {

// Extract the issued APPCTX_<APP> cookie from callbackResponse Set-Cookie headers
        String appCookiePair = applicationCookiePair();
        var resumed = group1.client().get()
                .uri(resumedUri)
                .header("Cookie", appCookiePair)
                .exchange()
                .returnResult(String.class);

        assertThat(resumed.getStatus().value())
                .as("resumed /oauth2/authorize body: %s", resumed.getResponseBody())
                .isEqualTo(302);
        String authRedirect = resumed.getResponseHeaders().getFirst("Location");
        assertThat(authRedirect)
                .isNotNull()
                .startsWith(scenario().redirectUri)
                .contains("code=")
                .contains("state=");

    }


    @Then("the invalid continuation returns to the application login")
    public void invalidContinuationFallback() {
        var app = group0.applications().findByCode(scenario().applicationCode).orElseThrow();
        assertThat(scenario().callback.getStatus().value()).isEqualTo(302);
        assertThat(scenario().callback.getResponseHeaders().getFirst("Location")).isEqualTo(app.getLoginUrl());
        assertThat(String.join(";", scenario().callback.getResponseHeaders().get("Set-Cookie")))
                .contains("APPCTX_" + scenario().applicationCode + "=", "APPCTX_CONT_" + scenario().applicationCode + "=", "Max-Age=0");
    }

    @Then("the Google callback rejects unverified email")
    public void rejectedUnverified() {
        assertGoogleFailure("email_not_verified", AuditEventType.GOOGLE_OIDC_FAILURE);
        assertThat(group0.users().findByEmail(scenario().email)).isEmpty();
    }

    @Then("the Google callback requires a password account link")
    public void rejectedCollision() {
        assertGoogleFailure("account_link_required", AuditEventType.GOOGLE_OIDC_LINK_REQUIRED);
        assertThat(group1.externalIdentities().findByIssuerAndSubject(ISSUER, scenario().subject)).isEmpty();
    }

    @Then("the Google failure handler returns to the application login")
    public void providerFailure() {
        var app = group0.applications().findByCode(scenario().applicationCode).orElseThrow();
        assertThat(scenario().callback.getStatus().value()).isEqualTo(302);
        assertThat(scenario().callback.getResponseHeaders().getFirst("Location"))
                .isEqualTo(app.getLoginUrl() + "?error=google_auth_failed");
        assertThat(String.join(";", scenario().callback.getResponseHeaders().get("Set-Cookie")))
                .contains("APPCTX_CONT_" + scenario().applicationCode + "=", "Max-Age=0");
    }

    private void assertGoogleFailure(String error, AuditEventType event) {
        var app = group0.applications().findByCode(scenario().applicationCode).orElseThrow();
        assertThat(scenario().callback.getStatus().value()).isEqualTo(302);
        assertThat(scenario().callback.getResponseHeaders().getFirst("Location")).isEqualTo(app.getLoginUrl() + "?error=" + error);
        assertThat(String.join(";", scenario().callback.getResponseHeaders().get("Set-Cookie")))
                .contains("APPCTX_CONT_" + scenario().applicationCode + "=", "Max-Age=0");
        assertThat(group1.audits().findAll()).anyMatch(a -> app.getId().equals(a.getApplicationId())
                && a.getEventType() == event && a.getOutcome() == AuditOutcome.DENIED);
    }

    @Given("Google OAuth has {string} provider response")
    public void invalidProviderResponse(String failure) {
        switch (failure) {
            case "invalid signature" -> invalidSignatureFlow();
            case "incorrect nonce" -> incorrectNonceFlow();
            case "mismatched state" -> mismatchedStateFlow();
            default -> throw new IllegalArgumentException(failure);
        }
    }
    private final com.savannah.identity.bdd.support.ScenarioContext context;

    private String applicationCookiePair() {
        String appCookieName = ApplicationContextCookie.name(scenario().applicationCode);
        List<String> strings = scenario().callback.getResponseHeaders().get("Set-Cookie");
        assert strings != null;
        return strings.stream()
                .map(header -> header.split(";", 2)[0])
                .filter(pair -> pair.startsWith(appCookieName + "="))
                .findFirst()
                .orElseThrow(() -> new AssertionError("Missing " + appCookieName + " cookie"));

    }

    private State scenario() { return context.state(State.class, State::new); }

    static class State {
        String browserCookies, nonce, authorizationState;
        org.springframework.test.web.servlet.client.EntityExchangeResult<String> callback;
        String subject = SUBJECT;
        String applicationCode;
        String email;
        String failureMode = "none";
        String continuationCookie;
        String originalState;
        String redirectUri;
        String authorizationClient;
        boolean fullContinuation;
    }
}
