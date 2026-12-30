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
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.core.env.Environment;
import org.springframework.test.web.servlet.client.RestTestClient;

/** Exercises Spring Security's real authorization-code callback using only local WireMock endpoints. */
@Slf4j
public class GoogleOidcHttpFlowSteps {
    private static final String ISSUER = "http://localhost:9561";
    private static final String CLIENT_ID = "identity-google-local";
    private static final String SUBJECT = "google-bdd-subject";
    private String subject = SUBJECT;
    private static final RSAKey GOOGLE_TEST_KEY = createSigningKey("bdd-google-key");
    @Autowired @Qualifier("googleOidcWireMock") WireMockServer googleServer;
    @Autowired ApplicationRepository applications;
    @Autowired ApplicationOauthClientRepository clients;
    @Autowired IdentityUserRepository users;
    @Autowired ApplicationAccountRepository accounts;
    @Autowired ApplicationAccountAuthMethodRepository methods;
    @Autowired com.savannah.identity.bdd.support.RecordingJavaMailSender mail;
    @Autowired RestTestClient client;
    @Autowired ExternalIdentityRepository externalIdentities;
    @Autowired IdentityAuditEventRepository audits;
    @Autowired org.springframework.security.crypto.password.PasswordEncoder encoder;
    @Autowired ApplicationPasswordCredentialRepository credentials;
    @Autowired com.savannah.identity.security.ApplicationContinuation continuations;
    @Autowired com.savannah.identity.service.ApplicationService applicationService;
    @Autowired
    Environment environment;

    private org.springframework.test.web.servlet.client.EntityExchangeResult<String> callback;
    private String applicationCode;
    private String email;
    private String failureMode = "none";
    private String continuationCookie;
    private String originalState;
    private String redirectUri;
    private String authorizationClient;
    private boolean fullContinuation;

    @Given("Google OAuth is configured for an enabled Savannah application")
    public void configuredApplication() {
        failureMode = "none";
        subject = "google-bdd-subject-" + UUID.randomUUID();
        fullContinuation = false;
        continuationCookie = null;
        email = "google-http-flow-" + UUID.randomUUID() + "@identity.test";
        var existingClient = clients.findByClientId(CLIENT_ID);
        Application app;
        if (existingClient.isPresent()) {
            app = applications.findById(existingClient.orElseThrow().getApplicationId()).orElseThrow();
            applicationCode = app.getCode();
        } else {
            applicationCode = "GOOGLE_" + UUID.randomUUID().toString().replace("-", "").substring(0, 10).toUpperCase();
            app = new Application(applicationCode, applicationCode, com.savannah.identity.bdd.support.BddFixtures.appUrl(applicationCode, "login"),
                    com.savannah.identity.bdd.support.BddFixtures.appUrl(applicationCode, "activate"), com.savannah.identity.bdd.support.BddFixtures.appUrl(applicationCode, "reset-password"));
            app.setGoogleOidcEnabled(true);
            app = applications.saveAndFlush(app);
            clients.saveAndFlush(new ApplicationOauthClient(app.getId(), CLIENT_ID, "OIDC", "openid,email,profile"));
        }
        mail.clear();
        googleServer.resetAll();
        googleServer.stubFor(get(urlEqualTo("/.well-known/openid-configuration"))
                .willReturn(okJson(resource("wiremock/google/openid-configuration.json"))));
        googleServer.stubFor(get(urlEqualTo("/userinfo")).willReturn(okJson("{\"sub\":\"" + subject
                + "\",\"email\":\"" + email + "\",\"email_verified\":true,\"name\":\"Google BDD User\"}")));
        log.info("Google OIDC scenario stubs configured: discovery and userinfo");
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
        List<String> cookieStrings = redirect.getResponseHeaders().get("Set-Cookie");
        assert cookieStrings != null;
        String browserCookies = String.join("; ", cookieStrings.stream()
                .map(value -> value.split(";", 2)[0]).toList());
        String location = redirect.getResponseHeaders().getFirst("Location");
        assert location != null;
        Map<String, String> authorization = query(URI.create(location));
        String nonce = authorization.get("nonce");
        String state = authorization.get("state");
        assertThat(nonce).isNotBlank();
        assertThat(state).isNotBlank();

        RSAKey key = GOOGLE_TEST_KEY;
        googleServer.stubFor(get(urlEqualTo("/jwks"))
                .willReturn(okJson(new JWKSet(key.toPublicJWK()).toString())));
        SignedJWT idToken = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256)
                .keyID(key.getKeyID()).build(), new JWTClaimsSet.Builder()
                .issuer(ISSUER).subject(subject).audience(CLIENT_ID)
                .issueTime(new Date()).expirationTime(Date.from(Instant.now().plusSeconds(300)))
                .claim("nonce", "nonce".equals(failureMode) ? nonce + "-mismatch" : nonce)
                .claim("email", email).claim("email_verified", !"unverified".equals(failureMode))
                .claim("name", "Google BDD User").build());
        idToken.sign(new RSASSASigner("signature".equals(failureMode)
                ? new RSAKeyGenerator(2048).keyID("wrong-bdd-google-key").generate() : key));
        String tokenBody = "{\"access_token\":\"wiremock-access-token\",\"token_type\":\"Bearer\","
                + "\"expires_in\":300,\"scope\":\"openid profile email\",\"id_token\":\""
                + idToken.serialize() + "\"}";
        googleServer.stubFor(post(urlEqualTo("/token")).willReturn(okJson(tokenBody)));
        log.info("Google OIDC scenario stubs configured: signed token and matching JWKS");

        String callbackState = "state".equals(failureMode) ? state + "-mismatch" : state;
        if (continuationCookie != null) browserCookies += "; " + continuationCookie;
        callback = client.get()
                .uri("/login/oauth2/code/google?code=valid-bdd-code&state={state}", callbackState)
                .header("Cookie", browserCookies).exchange().returnResult(String.class);
    }

    @Then("the OAuth callback creates an active account without sending activation mail")
    public void verifyAccount() {
        assertThat(callback.getStatus().value())
                .as("callback location: %s; response body: %s",
                        callback.getResponseHeaders().getFirst("Location"), callback.getResponseBody())
                .isEqualTo(302);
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

    @Given("Google OAuth has a browser authorization continuation")
    public void fullContinuationSetup() {
        configuredApplication();
        fullContinuation = true;
        String suffix = UUID.randomUUID().toString();
        authorizationClient = "continuation-" + suffix;
        redirectUri = "https://bff.savannah.test/callback";
        var app = applications.findByCode(applicationCode).orElseThrow();
        applicationService.createClientRegistration(app.getCode(), authorizationClient, "CONFIDENTIAL_BFF", "openid", redirectUri);
        originalState = "state-" + suffix;
        var first = client.get().uri("/oauth2/authorize?response_type=code&client_id={id}&redirect_uri={redirect}&scope=openid&code_challenge={challenge}&code_challenge_method=S256&state={state}",
                authorizationClient, redirectUri, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-abcdef", originalState)
                .header("Accept", "text/html").exchange().returnResult(String.class);
        assertThat(first.getStatus().value()).isEqualTo(302);
        assertThat(first.getResponseHeaders().getFirst("Location")).isEqualTo(app.getLoginUrl());
        String raw = first.getResponseHeaders().get("Set-Cookie").stream()
                .filter(c -> c.startsWith("APPCTX_CONT_" + applicationCode + "=")).findFirst().orElseThrow();
        assertThat(raw).contains("HttpOnly", "Path=/bdd");
        continuationCookie = raw.split(";", 2)[0];
    }

    @Given("Google OAuth receives a {string} continuation")
    public void invalidContinuation(String mode) {
        fullContinuationSetup();
        String original = continuationCookie;
        if ("tampered".equals(mode)) {
            continuationCookie = original.substring(0, original.length() - 1) + "x";
        } else if ("other-application".equals(mode)) {
            var request = new org.springframework.mock.web.MockHttpServletRequest();
            request.setContextPath("/bdd");
            var response = new org.springframework.mock.web.MockHttpServletResponse();
            continuations.save(request, response, "OTHER_APP", "client_id=other");
            continuationCookie = response.getHeader("Set-Cookie").split(";", 2)[0]
                    .replace("APPCTX_CONT_OTHER_APP=", "APPCTX_CONT_" + applicationCode + "=");
        } else if ("expired".equals(mode)) {
            String value = original.split("=", 2)[1];
            String[] parts = value.split("\\.", 2);
            String payload = new String(java.util.Base64.getUrlDecoder().decode(parts[0]), StandardCharsets.UTF_8);
            String[] lines = payload.split("\n", 3);
            String encoded = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(
                    (lines[0] + "\n1\n" + lines[2]).getBytes(StandardCharsets.UTF_8));
            try {
                byte[] key = java.util.Base64.getDecoder().decode(
                        "YmRkLWxvY2FsLWtleS10aGF0LWlzLWxvbmdlci10aGFuLTMyLWNoYXJhY3RlcnM=");
                var mac = javax.crypto.Mac.getInstance("HmacSHA256");
                mac.init(new javax.crypto.spec.SecretKeySpec(key, "HmacSHA256"));
                continuationCookie = original.split("=", 2)[0] + "=" + encoded + "." +
                        java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(
                                mac.doFinal(encoded.getBytes(StandardCharsets.US_ASCII)));
            } catch (java.security.GeneralSecurityException failure) {
                throw new IllegalStateException(failure);
            }
        }
    }

    @Given("Google OAuth returns an unverified email")
    public void unverifiedEmail() { fullContinuationSetup(); failureMode = "unverified"; }

    @Given("Google OAuth matches an unlinked password account")
    public void collision() {
        fullContinuationSetup();
        var app = applications.findByCode(applicationCode).orElseThrow();
        var owner = users.saveAndFlush(new IdentityUser(email, "Password Owner", null));
        var account = accounts.saveAndFlush(new ApplicationAccount(owner.getId(), app.getId(), ApplicationAccountStatus.ACTIVE));
        methods.saveAndFlush(new ApplicationAccountAuthMethod(account.getId(), "PASSWORD", EntityStatus.ACTIVE));
        credentials.saveAndFlush(new ApplicationPasswordCredential(account.getId(),
                encoder.encode("Existing-Password-123"), Instant.now()));
    }

    @Given("Google OAuth returns an invalid token signature with continuation")
    public void invalidSignatureContinuation() { fullContinuationSetup(); failureMode = "signature"; }

    @Then("the Google callback resumes the original authorization request")
    public void continuationRoundTrip() {
        String location = callback.getResponseHeaders().getFirst("Location");
        assertThat(location).isNotNull().startsWith("/bdd/oauth2/authorize?");
        URI resumedUri = location.startsWith("http")
                ? URI.create(location)
                : URI.create("http://localhost:" + environment.getProperty("local.server.port") + location);

// Extract the issued APPCTX_<APP> cookie from callbackResponse Set-Cookie headers
        String appCookieName = ApplicationContextCookie.name(applicationCode);
        List<String> strings = callback.getResponseHeaders().get("Set-Cookie");
        assert strings != null;
        String appCookiePair = strings.stream()
                .map(header -> header.split(";", 2)[0])
                .filter(pair -> pair.startsWith(appCookieName + "="))
                .findFirst()
                .orElseThrow(() -> new AssertionError("Missing " + appCookieName + " cookie"));

        var resumed = client.get()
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
                .startsWith(redirectUri)
                .contains("code=")
                .contains("state=");
    }

    @Then("the invalid continuation returns to the application login")
    public void invalidContinuationFallback() {
        var app = applications.findByCode(applicationCode).orElseThrow();
        assertThat(callback.getStatus().value()).isEqualTo(302);
        assertThat(callback.getResponseHeaders().getFirst("Location")).isEqualTo(app.getLoginUrl());
        assertThat(String.join(";", callback.getResponseHeaders().get("Set-Cookie")))
                .contains("APPCTX_" + applicationCode + "=", "APPCTX_CONT_" + applicationCode + "=", "Max-Age=0");
    }

    @Then("the Google callback rejects unverified email")
    public void rejectedUnverified() {
        assertGoogleFailure("email_not_verified", AuditEventType.GOOGLE_OIDC_FAILURE);
        assertThat(users.findByEmail(email)).isEmpty();
    }

    @Then("the Google callback requires a password account link")
    public void rejectedCollision() {
        assertGoogleFailure("account_link_required", AuditEventType.GOOGLE_OIDC_LINK_REQUIRED);
        assertThat(externalIdentities.findByIssuerAndSubject(ISSUER, subject)).isEmpty();
    }

    @Then("the Google failure handler returns to the application login")
    public void providerFailure() {
        var app = applications.findByCode(applicationCode).orElseThrow();
        assertThat(callback.getStatus().value()).isEqualTo(302);
        assertThat(callback.getResponseHeaders().getFirst("Location"))
                .isEqualTo(app.getLoginUrl() + "?error=google_auth_failed");
        assertThat(String.join(";", callback.getResponseHeaders().get("Set-Cookie")))
                .contains("APPCTX_CONT_" + applicationCode + "=", "Max-Age=0");
    }

    private void assertGoogleFailure(String error, AuditEventType event) {
        var app = applications.findByCode(applicationCode).orElseThrow();
        assertThat(callback.getStatus().value()).isEqualTo(302);
        assertThat(callback.getResponseHeaders().getFirst("Location")).isEqualTo(app.getLoginUrl() + "?error=" + error);
        assertThat(String.join(";", callback.getResponseHeaders().get("Set-Cookie")))
                .contains("APPCTX_CONT_" + applicationCode + "=", "Max-Age=0");
        assertThat(audits.findAll()).anyMatch(a -> app.getId().equals(a.getApplicationId())
                && a.getEventType() == event && a.getOutcome() == AuditOutcome.DENIED);
    }

}
