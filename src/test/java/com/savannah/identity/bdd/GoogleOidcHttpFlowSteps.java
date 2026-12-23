package com.savannah.identity.bdd;

import static org.assertj.core.api.Assertions.assertThat;
import static com.github.tomakehurst.wiremock.client.WireMock.*;

import com.github.tomakehurst.wiremock.WireMockServer;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.savannah.identity.domain.*;
import com.savannah.identity.repository.*;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.net.CookieManager;
import java.net.CookiePolicy;
import java.net.URI;
import java.net.URLDecoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.web.server.LocalServerPort;

/** Exercises Spring Security's real authorization-code callback using only local WireMock endpoints. */
public class GoogleOidcHttpFlowSteps {
    private static final String ISSUER = "http://localhost:9561";
    private static final String CLIENT_ID = "identity-google-local";
    private static final String EMAIL = "google-http-flow@identity.test";
    private static final String SUBJECT = "google-bdd-subject";
    @Autowired WireMockServer googleServer;
    @Autowired ApplicationRepository applications;
    @Autowired ApplicationOauthClientRepository clients;
    @Autowired IdentityUserRepository users;
    @Autowired ApplicationAccountRepository accounts;
    @Autowired ApplicationAccountAuthMethodRepository methods;
    @Autowired com.savannah.identity.bdd.support.RecordingJavaMailSender mail;
    @LocalServerPort int port;
    @Value("${server.servlet.context-path}") String contextPath;

    private HttpResponse<String> callback;
    private String applicationCode;

    @Given("Google OAuth is configured for an enabled Savannah application")
    public void configuredApplication() {
        applicationCode = "GOOGLE_" + UUID.randomUUID().toString().replace("-", "").substring(0, 10).toUpperCase();
        Application app = applications.saveAndFlush(new Application(applicationCode, applicationCode));
        app.setGoogleOidcEnabled(true);
        applications.saveAndFlush(app);
        clients.saveAndFlush(new ApplicationOauthClient(app.getId(), CLIENT_ID, "OIDC", "openid,email,profile"));
        mail.clear();
        googleServer.resetAll();
        googleServer.stubFor(get(urlEqualTo("/.well-known/openid-configuration"))
                .willReturn(okJson(resource("wiremock/google/openid-configuration.json"))));
        googleServer.stubFor(get(urlEqualTo("/userinfo")).willReturn(okJson(resource("wiremock/google/userinfo.json"))));
        System.out.println("[WireMock Google OIDC] Scenario stubs: GET /.well-known/openid-configuration, GET /userinfo");
    }

    @When("the browser completes Google's authorization-code login")
    public void completeAuthorizationCodeLogin() throws Exception {
        CookieManager cookies = new CookieManager(null, CookiePolicy.ACCEPT_ALL);
        HttpClient browser = HttpClient.newBuilder().cookieHandler(cookies)
                .followRedirects(HttpClient.Redirect.NEVER).build();
        URI start = URI.create("http://localhost:" + port + contextPath + "/oauth2/authorization/google");
        HttpResponse<String> redirect = browser.send(HttpRequest.newBuilder(start).GET().build(),
                HttpResponse.BodyHandlers.ofString());
        assertThat(redirect.statusCode()).isBetween(300, 399);
        Map<String, String> authorization = query(URI.create(redirect.headers().firstValue("Location").orElseThrow()));
        String nonce = authorization.get("nonce");
        String state = authorization.get("state");
        assertThat(nonce).isNotBlank();
        assertThat(state).isNotBlank();

        var key = new RSAKeyGenerator(2048).keyID("bdd-google-key").generate();
        googleServer.stubFor(get(urlEqualTo("/jwks"))
                .willReturn(okJson(new JWKSet(key.toPublicJWK()).toString())));
        SignedJWT idToken = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256)
                .keyID(key.getKeyID()).build(), new JWTClaimsSet.Builder()
                .issuer(ISSUER).subject(SUBJECT).audience(CLIENT_ID)
                .issueTime(new Date()).expirationTime(Date.from(Instant.now().plusSeconds(300)))
                .claim("nonce", nonce).claim("email", EMAIL).claim("email_verified", true)
                .claim("name", "Google BDD User").build());
        idToken.sign(new RSASSASigner(key));
        String tokenBody = "{\"access_token\":\"wiremock-access-token\",\"token_type\":\"Bearer\","
                + "\"expires_in\":300,\"scope\":\"openid profile email\",\"id_token\":\""
                + idToken.serialize() + "\"}";
        googleServer.stubFor(post(urlEqualTo("/token")).willReturn(okJson(tokenBody)));
        System.out.println("[WireMock Google OIDC] Scenario stubs: POST /token (signed RS256 ID token), GET /jwks (matching public key)");

        URI callbackUri = URI.create("http://localhost:" + port + contextPath
                + "/login/oauth2/code/google?code=valid-bdd-code&state="
                + java.net.URLEncoder.encode(state, StandardCharsets.UTF_8));
        callback = browser.send(HttpRequest.newBuilder(callbackUri).GET().build(),
                HttpResponse.BodyHandlers.ofString());
    }

    @Then("the OAuth callback creates an active account without sending activation mail")
    public void verifyAccount() {
        assertThat(callback.statusCode()).isEqualTo(204);
        IdentityUser user = users.findByEmailIgnoreCase(EMAIL).orElseThrow();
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

    private static Map<String, String> query(URI uri) {
        Map<String, String> values = new HashMap<>();
        for (String pair : uri.getRawQuery().split("&")) {
            String[] parts = pair.split("=", 2);
            values.put(URLDecoder.decode(parts[0], StandardCharsets.UTF_8),
                    parts.length == 1 ? "" : URLDecoder.decode(parts[1], StandardCharsets.UTF_8));
        }
        return values;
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
