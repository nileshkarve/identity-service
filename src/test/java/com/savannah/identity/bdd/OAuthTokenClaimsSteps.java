package com.savannah.identity.bdd;
import com.savannah.identity.entity.ApplicationOauthClient;
import com.savannah.identity.util.CryptoUtils;

import static org.assertj.core.api.Assertions.assertThat;

import com.nimbusds.jwt.SignedJWT;
import com.savannah.identity.entity.Application;
import com.savannah.identity.entity.ApplicationAccount;
import com.savannah.identity.entity.ApplicationAccountAuthMethod;
import com.savannah.identity.bdd.support.BddFixtures;
import com.savannah.identity.entity.EntityStatus;
import com.savannah.identity.entity.IdentityRole;
import com.savannah.identity.entity.IdentityServiceRole;
import com.savannah.identity.entity.IdentityUser;
import com.savannah.identity.entity.IdentityUserRole;
import com.savannah.identity.entity.ActorType;
import com.savannah.identity.dto.EmailChangeRequest;
import com.savannah.identity.dto.UpdateClientRequest;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.http.MediaType;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.web.util.UriComponentsBuilder;

public class OAuthTokenClaimsSteps {
    private final com.savannah.identity.bdd.support.OAuthTokenClaimsStepsDependencies.Group0 group0;
    private final com.savannah.identity.bdd.support.OAuthTokenClaimsStepsDependencies.Group1 group1;
    private final com.savannah.identity.bdd.support.OAuthTokenClaimsStepsDependencies.Group2 group2;
    public OAuthTokenClaimsSteps(com.savannah.identity.bdd.support.OAuthTokenClaimsStepsDependencies.Group0 group0, com.savannah.identity.bdd.support.OAuthTokenClaimsStepsDependencies.Group1 group1, com.savannah.identity.bdd.support.OAuthTokenClaimsStepsDependencies.Group2 group2, org.springframework.core.env.Environment environment) {
        this.context = group0.context();
        this.group0 = group0;
        this.group1 = group1;
        this.group2 = group2;
        this.environment = environment;
        this.issuer = environment.getRequiredProperty("identity.oauth2.issuer");
        this.contextPath = environment.getProperty("server.servlet.context-path", "");
        this.consoleRedirectUri = environment.getRequiredProperty("identity.oauth2.console-redirect-uri");
    }

    private static final String PASSWORD = "OAuth-BDD-Password-2026!";
    private static final String VERIFIER = "oauth-bdd-pkce-verifier-that-is-long-enough-2026";
    private static final String REDIRECT_URI = "https://client.identity.test/callback";

    private final String issuer;
    private final org.springframework.core.env.Environment environment;
    private final String contextPath;
    private final String consoleRedirectUri;



















    @Given("an active application account and confidential BFF client")
    public void createBffClientAndAccount() {
        String suffix = UUID.randomUUID().toString().replace("-", "").substring(0, 12).toLowerCase();
        scenario().appCode = "OAUTH_" + suffix.toUpperCase();
        scenario().clientId = "bff-" + suffix;
        scenario().email = "oauth-" + suffix + "@identity.test";
        scenario().redirectUri = REDIRECT_URI;
        scenario().scope = "openid " + scenario().appCode.toLowerCase() + ":read";
        BddFixtures.PasswordAccount fixture = group2.fixtures().createActivePasswordAccount(scenario().appCode, scenario().email, PASSWORD);
        Application app = fixture.application();
        IdentityUser user = fixture.user();
        ApplicationAccount account = fixture.account();
        var registration = group1.applicationService().createClientRegistration(scenario().appCode, scenario().clientId, "CONFIDENTIAL_BFF", scenario().scope, scenario().redirectUri);
        scenario().clientSecret = registration.clientSecret();
        scenario().userId = user.getId().toString();
        scenario().accountId = account.getId().toString();
        scenario().applicationReference = group2.sessions().authenticate(scenario().email, scenario().appCode, PASSWORD, "127.0.0.1").reference();
    }

    @Given("an active console account with the administrator role")
    public void createConsoleAccount() {
        String suffix = UUID.randomUUID().toString().replace("-", "").substring(0, 12).toLowerCase();
        scenario().appCode = "IDENTITY_CONSOLE";
        scenario().clientId = "identity-console";
        scenario().email = "console-oauth-" + suffix + "@identity.test";
        scenario().redirectUri = consoleRedirectUri;
        scenario().scope = "openid profile email identity:console";
        BddFixtures.PasswordAccount fixture = group2.fixtures().createActivePasswordAccount(scenario().appCode, scenario().email, PASSWORD);
        IdentityUser user = fixture.user();
        ApplicationAccount account = fixture.account();
        IdentityRole adminRole = group1.roles().findByRoleCode(IdentityServiceRole.IDENTITY_SERVICE_ADMIN.name()).orElseThrow();
        group1.userRoles().saveAndFlush(new IdentityUserRole(user.getId(), adminRole.getId()));
        scenario().applicationReference = group2.sessions().authenticate(scenario().email, scenario().appCode, PASSWORD, "127.0.0.1").reference();
        scenario().userId = user.getId().toString();
        scenario().accountId = account.getId().toString();
    }

    @Given("an active Google OIDC account and confidential BFF client")
    public void createGoogleAccountAndBffClient() {
        String suffix = UUID.randomUUID().toString().replace("-", "").substring(0, 12).toLowerCase();
        scenario().appCode = "GOOGLE_" + suffix.toUpperCase();
        scenario().clientId = "bff-google-" + suffix;
        scenario().email = "google-token-" + suffix + "@identity.test";
        scenario().redirectUri = REDIRECT_URI;
        scenario().scope = scenario().appCode.toLowerCase() + ":read";
        BddFixtures.PasswordAccount fixture = group2.fixtures().createActivePasswordAccount(scenario().appCode, scenario().email, PASSWORD);
        var googleMethod = new ApplicationAccountAuthMethod(fixture.account().getId(), "GOOGLE_OIDC", EntityStatus.ACTIVE);
        group0.authMethods().saveAndFlush(googleMethod);
        var registration = group1.applicationService().createClientRegistration(scenario().appCode, scenario().clientId, "CONFIDENTIAL_BFF", scenario().scope, scenario().redirectUri);
        scenario().clientSecret = registration.clientSecret();
        scenario().userId = fixture.user().getId().toString();
        scenario().accountId = fixture.account().getId().toString();
        scenario().applicationReference = group2.sessions().federated(fixture.account().getId(), fixture.application().getId()).reference();
    }

    @When("the user completes authorization code login with S256 PKCE")
    public void completeBffAuthorization() throws Exception {
        scenario().authorizationCode = requestAuthorization(scenario().clientId, scenario().redirectUri, scenario().scope, pkceChallenge());
        exchangeCode(scenario().authorizationCode, VERIFIER, scenario().redirectUri, false);
    }

    @When("the user requests an authorization code with valid S256 PKCE")
    public void requestCodeWithoutExchange() throws Exception {
        scenario().authorizationCode = requestAuthorization(scenario().clientId, scenario().redirectUri, scenario().scope, pkceChallenge());
    }

    @When("the user completes console authorization with S256 PKCE")
    public void completeConsoleAuthorization() throws Exception {
        scenario().authorizationCode = requestAuthorization(scenario().clientId, scenario().redirectUri, scenario().scope, pkceChallenge());
        exchangeCode(scenario().authorizationCode, VERIFIER, scenario().redirectUri, true);
    }

    @When("the user requests authorization without a PKCE challenge")
    public void requestWithoutPkce() throws Exception {
        requestAuthorizationResponse(scenario().clientId, scenario().redirectUri, scenario().scope, null, null);
        scenario().status = scenario().lastAuthorizationStatus;
    }

    @When("the user requests authorization with a different redirect URI")
    public void requestWrongRedirect() throws Exception {
        requestAuthorizationResponse(scenario().clientId, "https://attacker.identity.test/callback", scenario().scope,
                pkceChallenge(), "S256");
        scenario().status = scenario().lastAuthorizationStatus;
    }

    @Then("authorization is rejected")
    public void authorizationRejected() { assertThat(scenario().status).isBetween(400, 499);
    }

    @Then("the access token contains the identity and application claims")
    public void assertAccessTokenClaims() throws Exception {
        var claims = SignedJWT.parse(scenario().accessToken).getJWTClaimsSet();
        assertThat(claims.getIssuer()).isEqualTo(issuer);
        assertThat(claims.getSubject()).isEqualTo(scenario().userId);
        assertThat(claims.getStringClaim("acct_id")).isEqualTo(scenario().accountId);
        assertThat(claims.getStringClaim("app")).isEqualTo(scenario().appCode);
        assertThat(claims.getAudience()).contains(scenario().appCode.toLowerCase() + "-api");
        assertThat(claims.getAudience()).doesNotContain("another-app-api");
        assertThat(claims.getStringClaim("client_id")).isEqualTo(scenario().clientId);
        assertThat(claims.getStringListClaim("amr")).contains("pwd");
        assertThat(claims.getIssueTime()).isNotNull();
        assertThat(claims.getExpirationTime()).isAfter(claims.getIssueTime());
        assertThat(claims.getJWTID()).isNotBlank();
        assertThat(claims.getStringClaim("azp")).isNull();
        assertAccessTokenClaimsDetails0();
    }
    private void assertAccessTokenClaimsDetails0() throws Exception  {
        assertThat(scenario().refreshToken).isNotBlank();
        assertThat(scenario().idToken).isNotBlank();
        var oidcClaims = SignedJWT.parse(scenario().idToken).getJWTClaimsSet();
        assertThat(oidcClaims.getStringClaim("azp")).isEqualTo(scenario().clientId);
        assertThat(oidcClaims.getAudience()).contains(scenario().clientId);

    }


    @Then("the access token authentication method is federated")
    public void assertFederatedAmr() throws Exception {
        assertThat(SignedJWT.parse(scenario().accessToken).getJWTClaimsSet().getStringListClaim("amr"))
                .containsExactly("federated");
    }

    @When("the user refreshes the access token")
    public void refreshToken() {
        String oldRefreshToken = scenario().refreshToken;
        Map<String, Object> refreshed = tokenRequest(Map.of("grant_type", "refresh_token", "refresh_token", oldRefreshToken), false);
        assertThat(refreshed.get("access_token")).isInstanceOf(String.class);
        scenario().accessToken = (String) refreshed.get("access_token");
        scenario().refreshToken = (String) refreshed.get("refresh_token");
        scenario().responseBody = oldRefreshToken;
    }

    @Then("the refresh token rotates and the previous refresh token is rejected")
    public void assertRefreshRotationAndReuseRejection() {
        assertThat(scenario().refreshToken).isNotBlank().isNotEqualTo(scenario().responseBody);
        Map<String, Object> replay = tokenRequest(Map.of("grant_type", "refresh_token", "refresh_token", scenario().responseBody), false);
        assertThat(scenario().status).isBetween(400, 499);
        assertThat(replay).isEmpty();
    }

    @Then("an invalid PKCE verifier is rejected")
    public void invalidVerifierRejected() {
        var result = tokenRequestResult(Map.of("grant_type", "authorization_code", "code", scenario().authorizationCode,
                "redirect_uri", scenario().redirectUri, "code_verifier", "incorrect-verifier-value-that-is-long-enough"), false);
        assertThat(result.getStatus().value()).isBetween(400, 499);
    }

    @Then("the authorization code cannot be used a second time")
    public void authorizationCodeCannotReplay() {
        Map<String, Object> replay = tokenRequest(Map.of("grant_type", "authorization_code", "code", scenario().authorizationCode,
                "redirect_uri", scenario().redirectUri, "code_verifier", VERIFIER), false);
        assertThat(scenario().status).isBetween(400, 499);
        assertThat(replay).isEmpty();
    }

    @Then("the console access token contains the administrator role")
    public void assertConsoleRoleClaim() throws Exception {
        var claims = SignedJWT.parse(scenario().accessToken).getJWTClaimsSet();
        assertThat(claims.getStringListClaim("roles")).contains(IdentityServiceRole.IDENTITY_SERVICE_ADMIN.name());
        assertThat(claims.getStringClaim("client_id")).isEqualTo(scenario().clientId);
    }

    @Then("the console access token authorizes the current-user and administrator APIs")
    public void assertConsoleTokenAuthorizesApi() throws Exception {
        verifyAdminRequests();
        verifyActorAudit();
        assertConsoleTokenAuthorizesApiDetails1();
    }
    private void assertConsoleTokenAuthorizesApiDetails1() throws Exception  {
        String adminToken = scenario().accessToken;
        String oauthAppCode = group2.fixtures().uniqueCode("DISABLE_CLIENT");
        String oauthEmail = group2.fixtures().uniqueEmail("disable-client");
        group2.fixtures().createActivePasswordAccount(oauthAppCode, oauthEmail, PASSWORD);
        String oauthClientId = "bff-" + UUID.randomUUID().toString().replace("-", "");
        String oauthScope = oauthAppCode.toLowerCase() + ":read";
        scenario().redirectUri = REDIRECT_URI;
        scenario().clientId = oauthClientId;
        scenario().appCode = oauthAppCode;
        scenario().scope = oauthScope;
        scenario().applicationReference = group2.sessions().authenticate(oauthEmail, oauthAppCode, PASSWORD, "127.0.0.1").reference();
        group1.applicationService().createClientRegistration(oauthAppCode, oauthClientId, "CONFIDENTIAL_BFF", oauthScope, scenario().redirectUri);
        var clientMapping = group1.oauthClients().findByClientId(oauthClientId).orElseThrow();
        disableAndCheckClient(oauthAppCode, oauthClientId, adminToken, oauthScope, clientMapping);
        enableAndCheckClient(oauthAppCode, oauthClientId, adminToken, clientMapping);

    }


    private void enableAndCheckClient(String oauthAppCode, String oauthClientId, String adminToken,
            ApplicationOauthClient clientMapping) {
        var enabled = group0.client().patch().uri("/api/v1/applications/{code}/oauth-clients/{clientId}", oauthAppCode, oauthClientId)
                .contentType(MediaType.APPLICATION_JSON)
                .headers(headers -> headers.setBearerAuth(adminToken))
                .body(new UpdateClientRequest(clientMapping.getClientType(), clientMapping.getAllowedScopes(),
                        clientMapping.getRedirectUris(), EntityStatus.ACTIVE))
                .exchange().returnResult(String.class);
        assertThat(enabled.getStatus().value()).isEqualTo(200);
        assertThat(group1.registeredClients().findByClientId(oauthClientId)).isNotNull();
    }

    private void disableAndCheckClient(String oauthAppCode, String oauthClientId, String adminToken,
            String oauthScope, ApplicationOauthClient clientMapping) throws Exception {
        var disabled = group0.client().patch().uri("/api/v1/applications/{code}/oauth-clients/{clientId}", oauthAppCode, oauthClientId)
                .contentType(MediaType.APPLICATION_JSON)
                .headers(headers -> headers.setBearerAuth(adminToken))
                .body(new UpdateClientRequest(clientMapping.getClientType(), clientMapping.getAllowedScopes(),
                        clientMapping.getRedirectUris(), EntityStatus.DISABLED))
                .exchange().returnResult(String.class);
        assertThat(disabled.getStatus().value()).isEqualTo(200);
        assertThat(group1.registeredClients().findByClientId(oauthClientId)).isNull();
        requestAuthorizationResponse(oauthClientId, scenario().redirectUri, scenario().scope, pkceChallenge(), "S256");
        assertThat(scenario().lastAuthorizationStatus).isNotEqualTo(302);
    }

    private void verifyAdminRequests() {
        var profile = group0.client().get().uri("/api/v1/users/me")
                .headers(headers -> headers.setBearerAuth(scenario().accessToken))
                .exchange().returnResult(String.class);
        assertThat(profile.getStatus().value()).isEqualTo(200);
        assertThat(profile.getResponseBody()).contains(scenario().email, scenario().userId);

        var rolesResponse = group0.client().get().uri("/api/v1/admin/roles")
                .headers(headers -> headers.setBearerAuth(scenario().accessToken))
                .exchange().returnResult(String.class);
        assertThat(rolesResponse.getStatus().value()).isEqualTo(200);

        var emailChange = group0.client().post().uri("/api/v1/users/me/email-change/challenges")
                .contentType(MediaType.APPLICATION_JSON)
                .headers(headers -> headers.setBearerAuth(scenario().accessToken))
                .body(new EmailChangeRequest("next-" + UUID.randomUUID() + "@identity.test"))
                .exchange().returnResult(String.class);
        assertThat(emailChange.getStatus().value()).isEqualTo(202);
    }

    private void verifyActorAudit() {
        UUID authenticatedUserId = UUID.fromString(scenario().userId);
        Long userRevisionCount = group1.entityManager().createQuery(
                        "select count(revision) from RevInfoEntity revision where revision.actorType = :actorType and revision.actorUserId = :userId",
                        Long.class)
                .setParameter("actorType", ActorType.USER)
                .setParameter("userId", authenticatedUserId)
                .getSingleResult();
        Long userEventCount = group1.entityManager().createQuery(
                        "select count(event) from IdentityAuditEvent event where event.actorType = :actorType and event.actorUserId = :userId",
                        Long.class)
                .setParameter("actorType", ActorType.USER)
                .setParameter("userId", authenticatedUserId)
                .getSingleResult();
        assertThat(userRevisionCount).isPositive();
        assertThat(userEventCount).isPositive();

    }

    @When("the BFF obtains a client-credentials token and submits registration over HTTP")
    public void clientCredentialsRegistration() {
        scenario().scope = scenario().appCode.toLowerCase(java.util.Locale.ROOT) + ":accounts.register";
        group1.applicationService().updateClient(scenario().appCode, scenario().clientId, "CONFIDENTIAL_BFF",
                scenario().scope, scenario().redirectUri, null);
        Map<String, Object> token = tokenRequest(Map.of("grant_type", "client_credentials", "scope", scenario().scope), false);
        assertThat(scenario().status).isEqualTo(200);
        scenario().accessToken = (String) token.get("access_token");
        assertThat(scenario().accessToken).isNotBlank();
        scenario().email = "bff-http-" + UUID.randomUUID().toString().replace("-", "") + "@identity.test";
        var response = group0.client().post().uri("/internal/v1/application-accounts")
                .contentType(MediaType.APPLICATION_JSON)
                .headers(headers -> {
                    headers.setBearerAuth(scenario().accessToken);
                    headers.set("Idempotency-Key", UUID.randomUUID().toString());
                })
                .body(new com.savannah.identity.dto.RegistrationRequest(scenario().email, "Headless BFF User", null, "PASSWORD"))
                .exchange().returnResult(String.class);
        scenario().status = response.getStatus().value();
        scenario().responseBody = response.getResponseBody();
    }

    @Then("the client-credentials token authorizes internal registration")
    public void assertClientCredentialsRegistration() {
        assertThat(scenario().status).as("registration response: %s; client: %s", scenario().responseBody, scenario().clientId).isEqualTo(202);
        assertThat(scenario().responseBody).contains("PENDING_VERIFICATION", "deliveryStatus", "PENDING");
    }

    private String requestAuthorization(String clientId, String redirect, String requestedScope, String challenge) throws Exception {
        requestAuthorizationResponse(clientId, redirect, requestedScope, challenge, "S256");
        assertThat(scenario().lastAuthorizationStatus).isEqualTo(302);
        assertThat(scenario().lastLocation).as("authorization response body: %s", scenario().responseBody).isNotBlank();
        String code = queryParameter(URI.create(scenario().lastLocation), "code");
        assertThat(code).as("authorization response location: %s", scenario().lastLocation).isNotBlank();
        return code;
    }

    private void requestAuthorizationResponse(String clientId, String redirect, String requestedScope,
            String challenge, String method) throws Exception {
        var uri = UriComponentsBuilder.newInstance()
                .scheme("https").host("localhost").port(environment.getRequiredProperty("local.server.port", Integer.class))
                .path(contextPath).path("/oauth2/authorize")
                .queryParam("response_type", "code")
                .queryParam("client_id", clientId)
                .queryParam("redirect_uri", redirect)
                .queryParam("scope", requestedScope)
                .queryParam("state", UUID.randomUUID().toString());
        if (challenge != null) uri.queryParam("code_challenge", challenge);
        if (method != null) uri.queryParam("code_challenge_method", method);
        captureAuthorization(uri);
    }

    private void captureAuthorization(UriComponentsBuilder uri) {
        var response = group0.client().get().uri(uri.build().encode().toUri())
                .header("Cookie", com.savannah.identity.security.ApplicationContextCookie.name(scenario().appCode) + "=" + scenario().applicationReference)
                .exchange().returnResult(String.class);
        scenario().lastAuthorizationStatus = response.getStatus().value();
        scenario().lastLocation = response.getResponseHeaders().getFirst("Location");
        scenario().responseBody = response.getResponseBody();
    }

    private void exchangeCode(String code, String verifier, String redirect, boolean publicClient) {
        Map<String, Object> tokens = tokenRequest(Map.of("grant_type", "authorization_code", "code", code,
                "redirect_uri", redirect, "code_verifier", verifier), publicClient);
        assertThat(scenario().status).isEqualTo(200);
        scenario().accessToken = (String) tokens.get("access_token");
        scenario().refreshToken = (String) tokens.get("refresh_token");
        scenario().idToken = (String) tokens.get("id_token");
    }

    private Map<String, Object> tokenRequest(Map<String, String> parameters, boolean publicClient) {
        var result = tokenRequestResult(parameters, publicClient);
        scenario().status = result.getStatus().value();
        if (scenario().status != 200 || result.getResponseBody() == null) return Map.of();
        java.util.Map<String, Object> values = new java.util.HashMap<>();
        for (String field : List.of("access_token", "refresh_token", "id_token")) {
            java.util.regex.Matcher matcher = java.util.regex.Pattern.compile("\\\"" + field + "\\\"\\s*:\\s*\\\"([^\\\"]+)\\\"")
                    .matcher(result.getResponseBody());
            if (matcher.find()) values.put(field, matcher.group(1));
        }
        return values;
    }

    private org.springframework.test.web.servlet.client.EntityExchangeResult<String> tokenRequestResult(
            Map<String, String> parameters, boolean publicClient) {
        LinkedMultiValueMap<String, String> form = new LinkedMultiValueMap<>();
        parameters.forEach(form::add);
        if (publicClient) form.add("client_id", scenario().clientId);
        var request = group0.client().post().uri("/oauth2/token").contentType(MediaType.APPLICATION_FORM_URLENCODED);
        if (!publicClient) request.headers(headers -> headers.setBasicAuth(scenario().clientId, scenario().clientSecret));
        return request.body(form).exchange().returnResult(String.class);
    }

    private String pkceChallenge() {
        try {
            byte[] digest = CryptoUtils.sha256(VERIFIER.getBytes(StandardCharsets.US_ASCII));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
        } catch (Exception ex) {
            throw new IllegalStateException("Could not create PKCE challenge", ex);
        }
    }

    private static String queryParameter(URI uri, String name) {
        for (String part : uri.getRawQuery().split("&")) {
            String[] pair = part.split("=", 2);
            if (URLDecoder.decode(pair[0], StandardCharsets.UTF_8).equals(name)) {
                return URLDecoder.decode(pair.length == 2 ? pair[1] : "", StandardCharsets.UTF_8);
            }
        }
        return null;
    }
    private final com.savannah.identity.bdd.support.ScenarioContext context;

    private State scenario() { return context.state(State.class, State::new); }

    static class State {
        String clientId;
        String email;
        String appCode;
        String clientSecret;
        String redirectUri;
        String scope;
        String applicationReference;
        String authorizationCode;
        String accessToken;
        String idToken;
        String refreshToken;
        String userId;
        String accountId;
        String responseBody;
        int status;
        int lastAuthorizationStatus;
        String lastLocation;
    }
}
