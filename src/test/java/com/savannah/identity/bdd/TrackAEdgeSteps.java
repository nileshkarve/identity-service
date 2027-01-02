package com.savannah.identity.bdd;
import com.savannah.identity.service.impl.DefaultApplicationUrlValidator;

import com.savannah.identity.entity.*;
import com.savannah.identity.repository.*;
import com.savannah.identity.bdd.support.RecordingJavaMailSender;
import com.savannah.identity.service.*;
import com.savannah.identity.security.GoogleRedirectError;
import io.cucumber.java.en.*;
import java.time.Instant;
import java.util.UUID;
import java.util.Map;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.client.RestTestClient;
import org.springframework.test.web.servlet.client.EntityExchangeResult;
import static org.assertj.core.api.Assertions.*;

public class TrackAEdgeSteps {
    private final ApplicationService applicationService;

    public TrackAEdgeSteps(ApplicationService applicationService, com.savannah.identity.bdd.support.TrackAEdgeStepsDependencies.Group0 group0, com.savannah.identity.bdd.support.TrackAEdgeStepsDependencies.Group1 group1, com.savannah.identity.bdd.support.TrackAEdgeStepsDependencies.Group2 group2) {
        this.applicationService = applicationService;
        this.group2 = group2;
        this.context = group0.context();
        this.apps = group0.apps();
        this.clients = group0.clients();
        this.users = group0.users();
        this.accounts = group0.accounts();
        this.methods = group0.methods();
        this.credentials = group0.credentials();
        this.challenges = group1.challenges();
        this.external = group1.external();
        this.audits = group1.audits();
        this.mail = group1.mail();
        this.http = group1.http();
        this.jdbc = group1.jdbc();
    }

    private final com.savannah.identity.bdd.support.TrackAEdgeStepsDependencies.Group2 group2;
    private final ApplicationRepository apps;
    private final ApplicationOauthClientRepository clients;
    private final IdentityUserRepository users;
    private final ApplicationAccountRepository accounts;
    private final ApplicationAccountAuthMethodRepository methods;
    private final ApplicationPasswordCredentialRepository credentials;
    private final IdentityChallengeRepository challenges;
    private final ExternalIdentityRepository external;
    private final IdentityAuditEventRepository audits;
    private final RecordingJavaMailSender mail;
    private final RestTestClient http;
    private final JdbcTemplate jdbc;


    @Given("a target application for edge flows")
    public void target() {
        String suffix = UUID.randomUUID().toString().replace("-", "");
        String host = "kosh-" + suffix + ".savannah.test";
        scenario().app = apps.saveAndFlush(new Application("KOSH_" + suffix.substring(0,8).toUpperCase(), "Kosh",
                "https://" + host + "/login", "https://" + host + "/activate?source=app",
                "https://" + host + "/reset?source=app"));
        scenario().app.setGoogleOidcEnabled(true);
        scenario().app = apps.saveAndFlush(scenario().app);
        scenario().clientId = "bff-" + suffix + "@service.test";
        scenario().scope = scenario().app.getCode().toLowerCase(java.util.Locale.ROOT) + ":accounts.register";
        scenario().secret = applicationService.createClientRegistration(scenario().app.getCode(), scenario().clientId,
                "CONFIDENTIAL_BFF", scenario().scope, "https://" + host + "/callback").clientSecret();
        createCaller();
        scenario().email = "edge-" + suffix + "@identity.test";
        scenario().key = UUID.randomUUID().toString();
        mail.clear();
    }

    private void createCaller() {
        var caller = users.saveAndFlush(new IdentityUser(scenario().clientId, "BFF", null));
        var console = apps.findByCode("IDENTITY_CONSOLE").orElseThrow();
        var ca = accounts.saveAndFlush(new ApplicationAccount(caller.getId(), console.getId(), ApplicationAccountStatus.ACTIVE, Instant.now()));
        methods.saveAndFlush(new ApplicationAccountAuthMethod(ca.getId(), "PASSWORD", EntityStatus.ACTIVE));
        credentials.saveAndFlush(new ApplicationPasswordCredential(ca.getId(), group2.encoder().encode("BFF-Caller-Password-123"), Instant.now()));
    }

    private String machineToken() {
        var form = new org.springframework.util.LinkedMultiValueMap<String, String>();
        form.add("grant_type", "client_credentials");
        form.add("scope", scenario().scope);
        return http.post().uri("/oauth2/token").contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .headers(headers -> headers.setBasicAuth(scenario().clientId, scenario().secret))
                .body(form).exchange().expectStatus().isOk().returnResult(Map.class).getResponseBody().get("access_token").toString();
    }

    private void register() {
        scenario().response = http.post().uri("/internal/v1/application-accounts")
                .headers(h -> { h.setBearerAuth(machineToken()); h.set("Idempotency-Key", scenario().key); })
                .contentType(MediaType.APPLICATION_JSON)
                .body(Map.of("email", scenario().email, "displayName", "Edge User", "authMethod", "PASSWORD"))
                .exchange().returnResult(String.class);
    }

    @When("the target BFF registers the user")
    public void submit() { register(); }
    @Then("the target activation email is sent")
    public void activationSent() {
        assertThat(scenario().response.getStatus().value()).isEqualTo(202);
        assertThat(mail.messageCount()).isEqualTo(1);
        assertThat(mail.latestMessage().getText()).contains(scenario().app.getActivationUrl() + "&token=");
        scenario().user = users.findByEmail(scenario().email).orElseThrow();
        scenario().account = accounts.findByIdentityUserIdAndApplicationId(scenario().user.getId(), scenario().app.getId()).orElseThrow();
    }
    @When("the target BFF submits a new registration key")
    public void newKey() { scenario().key = UUID.randomUUID().toString(); register(); }
    @Then("the registration is rate limited without another email")
    public void limited() {
        assertThat(scenario().response.getStatus().value()).isEqualTo(429);
        assertThat(Long.parseLong(scenario().response.getResponseHeaders().getFirst("Retry-After"))).isPositive();
        assertThat(scenario().response.getResponseBody()).contains("registration_cooldown");
        assertThat(mail.messageCount()).isEqualTo(1);
        assertThat(challenges.findFirstByApplicationAccountIdAndPurposeOrderByCreatedAtDesc(scenario().account.getId(),
                ChallengePurpose.ACCOUNT_ACTIVATION).orElseThrow().getStatus()).isEqualTo(ChallengeStatus.ACTIVE);
    }
    @When("the activation cooldown has elapsed and the target BFF registers again")
    public void elapsed() {
        jdbc.update("UPDATE IDENTITY_CHALLENGE SET CREATED_AT = ? WHERE TARGET_EMAIL = ?",
                java.sql.Timestamp.from(Instant.now().minusSeconds(120)), scenario().email);
        newKey();
    }
    @Then("the old challenge is revoked and a fresh target email is sent")
    public void refreshed() {
        assertThat(scenario().response.getStatus().value()).isEqualTo(202);
        assertThat(mail.messageCount()).isEqualTo(2);
        var all = challenges.findByIdentityUserIdAndApplicationAccountIdAndPurposeAndStatus(scenario().user.getId(), scenario().account.getId(),
                ChallengePurpose.ACCOUNT_ACTIVATION, ChallengeStatus.REVOKED);
        assertThat(all).hasSize(1);
        assertThat(challenges.findByIdentityUserIdAndApplicationAccountIdAndPurposeAndStatus(scenario().user.getId(), scenario().account.getId(),
                ChallengePurpose.ACCOUNT_ACTIVATION, ChallengeStatus.ACTIVE)).hasSize(1);
    }

    @Given("the target application has a selected {string} account")
    public void selectedAccount(String status) {
        scenario().user = users.saveAndFlush(new IdentityUser(scenario().email, "Edge User", null));
        scenario().account = accounts.saveAndFlush(new ApplicationAccount(scenario().user.getId(), scenario().app.getId(), ApplicationAccountStatus.valueOf(status), Instant.now()));
    }
    @Given("the target global identity is {string}")
    public void globalStatus(String status) {
        scenario().user = new IdentityUser(scenario().email, "Edge User", null);
        scenario().user.changeStatus(EntityStatus.valueOf(status));
        scenario().user = users.saveAndFlush(scenario().user);
    }
    @Then("registration conflicts with a denied {string} audit")
    public void conflictAudit(String reason) {
        assertThat(scenario().response.getStatus().value()).isEqualTo(409);
        assertAudit(AuditEventType.REGISTRATION, AuditOutcome.DENIED, reason);
    }
    private void assertAudit(AuditEventType type, AuditOutcome outcome, String reason) {
        assertThat(audits.findAll()).anyMatch(a -> scenario().app.getId().equals(a.getApplicationId())
                && a.getEventType() == type && a.getOutcome() == outcome && reason.equals(a.getSafeMetadata()));
    }
    @When("the target browser requests authorization")
    public void browser() { authorize("text/html"); }
    @When("the target browser requests authorization through the HTTPS proxy")
    public void browserThroughProxy() {
        scenario().response = http.get().uri("/oauth2/authorize?client_id={id}&response_type=code&code_challenge=abc&code_challenge_method=S256",
                scenario().clientId).header("Accept", "text/html")
                .header("X-Forwarded-Proto", "https")
                .header("X-Forwarded-Host", "dev-auth.savannah.com")
                .exchange().returnResult(String.class);
        assertThat(scenario().response.getStatus().is3xxRedirection()).isTrue();
        assertThat(scenario().response.getResponseHeaders().getFirst("Location")).startsWith("https://");
        assertThat(scenario().response.getResponseHeaders().get("Set-Cookie"))
                .anyMatch(c -> c.startsWith("APPCTX_CONT_") && c.contains("Secure")
                        && c.contains("HttpOnly") && c.contains("SameSite=Lax"));
    }
    private void authorize(String accept) {
        scenario().response = http.get().uri("/oauth2/authorize?client_id={id}&response_type=code&code_challenge=abc&code_challenge_method=S256",
                scenario().clientId).header("Accept", accept).exchange().returnResult(String.class);
    }
    @Then("the target browser receives a signed continuation")
    public void continuation() {
        assertThat(scenario().response.getStatus().value()).isEqualTo(302);
        assertThat(scenario().response.getResponseHeaders().getFirst("Location")).isEqualTo(scenario().app.getLoginUrl());
        assertThat(scenario().response.getResponseHeaders().get("Set-Cookie")).anyMatch(c ->
                c.startsWith("APPCTX_CONT_" + scenario().app.getCode() + "=") && c.contains("HttpOnly") && c.contains("Path=/bdd"));
        assertAudit(AuditEventType.AUTHENTICATION_FAILURE, AuditOutcome.DENIED, "application-session-required");
    }
    @When("the target API requests authorization")
    public void api() { authorize("application/json"); }
    @Then("the target API receives an authentication problem")
    public void apiProblem() {
        assertThat(scenario().response.getStatus().value()).isEqualTo(401);
        assertThat(scenario().response.getResponseHeaders().getContentType().toString()).contains("application/problem+json");
        assertThat(scenario().response.getResponseHeaders().getFirst("Location")).isNull();
        assertThat(scenario().response.getResponseBody()).contains(scenario().app.getCode());
    }
    @When("Google initiation is requested with application {string}")
    public void initiation(String code) {
        scenario().response = http.get().uri(code.isEmpty() ? "/oauth2/authorization/google" : "/oauth2/authorization/google?app=" + code)
                .exchange().returnResult(String.class);
    }
    @Then("Google initiation returns invalid application status {int}")
    public void invalidApp(int status) {
        assertThat(scenario().response.getStatus().value()).isEqualTo(status);
        assertThat(scenario().response.getResponseBody()).contains("invalid_application");
    }
    @Given("Google is disabled for the target application")
    public void disableGoogle() { scenario().app.setGoogleOidcEnabled(false); scenario().app = apps.saveAndFlush(scenario().app); }
    @When("Google initiation is requested for the target")
    public void initiateTarget() { initiation(scenario().app.getCode()); }
    @Then("Google redirects to the disabled target login")
    public void disabledRedirect() {
        assertThat(scenario().response.getStatus().value()).isEqualTo(302);
        assertThat(scenario().response.getResponseHeaders().getFirst("Location")).isEqualTo(scenario().app.getLoginUrl() + "?error=google_oidc_disabled");
        assertAudit(AuditEventType.GOOGLE_OIDC_FAILURE, AuditOutcome.DENIED, "google_oidc_disabled");
    }
    @When("the activation is resent for the target")
    public void resend() {
        jdbc.update("UPDATE IDENTITY_CHALLENGE SET CREATED_AT = ? WHERE TARGET_EMAIL = ? AND STATUS = ?",
                java.sql.Timestamp.from(Instant.now().minusSeconds(120)), scenario().email, "ACTIVE");
        mail.clear();
        scenario().response = http.post().uri("/api/v1/public/activations/resend").headers(h -> BrowserRequests.csrf(http, h)).contentType(MediaType.APPLICATION_JSON)
                .body(Map.of("email", scenario().email, "applicationCode", scenario().app.getCode())).exchange().returnResult(String.class);
    }
    @Then("the target resend email contains its activation URL")
    public void resendLink() {
        assertThat(scenario().response.getStatus().value()).isEqualTo(202);
        assertThat(mail.latestMessage().getText()).contains(scenario().app.getActivationUrl() + "&token=");
    }
    @Given("the target account is active for reset")
    public void resetAccount() { selectedAccount("ACTIVE"); }
    @When("a target password reset is requested")
    public void reset() {
        mail.clear();
        scenario().response = http.post().uri("/api/v1/public/password-resets").headers(h -> BrowserRequests.csrf(http, h)).contentType(MediaType.APPLICATION_JSON)
                .body(Map.of("email", scenario().email, "applicationCode", scenario().app.getCode())).exchange().returnResult(String.class);
    }
    @Then("the target reset email contains its reset URL")
    public void resetLink() {
        assertThat(scenario().response.getStatus().value()).isEqualTo(202);
        assertThat(mail.latestMessage().getText()).contains(scenario().app.getPasswordResetUrl() + "&token=");
    }
    @When("the target activation URL is corrupted and registration is submitted")
    public void corruptActivation() {
        jdbc.update("UPDATE APPLICATION SET ACTIVATION_URL = ? WHERE CODE = ?", "not-a-url", scenario().app.getCode());
        register();
    }
    @When("the target reset URL is corrupted and reset is requested")
    public void corruptReset() {
        jdbc.update("UPDATE APPLICATION SET PASSWORD_RESET_URL = ? WHERE CODE = ?", "not-a-url", scenario().app.getCode());
        reset();
    }
    @Then("the invalid link fails closed without email")
    public void invalidLink() {
        assertThat(scenario().response.getStatus().value()).isEqualTo(422);
        assertThat(scenario().response.getResponseBody()).contains("application_link_invalid");
        assertThat(mail.messageCount()).isZero();
    }


    private static final String ISSUER = "http://localhost:9561";



    @Given("the target application is inactive")
    public void inactiveApp() {
        scenario().app.update("Kosh", EntityStatus.DISABLED, scenario().app.getLoginUrl(), scenario().app.getActivationUrl(), scenario().app.getPasswordResetUrl());
        scenario().app = apps.saveAndFlush(scenario().app);
    }

    @When("Google initiation is requested for an inactive target")
    public void inactiveInitiation() { initiation(scenario().app.getCode()); }

    @Then("inactive Google initiation returns an invalid application problem")
    public void inactiveProblem() { invalidApp(404); }

    @Then("HTTPS-only application URL validation rejects HTTP")
    public void httpsValidation() {
        var validator = new DefaultApplicationUrlValidator(true);
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> validator.validate(
                "http://app.savannah.test/login", "https://app.savannah.test/activate",
                "https://app.savannah.test/reset")).isInstanceOf(ApplicationUrlValidationException.class);
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> validator.validateApplicationEmailActivationUrl(
                "http://app.savannah.test/activate")).isInstanceOf(ApplicationLinkException.class);
        validator.validate("https://app.savannah.test/login", "https://app.savannah.test/activate",
                "https://app.savannah.test/reset");
        validator.validateApplicationEmailActivationUrl("https://app.savannah.test/activate");
    }

    @Given("the target has an unverified pending password account")
    public void pendingGoogle() {
        selectedAccount("PENDING_VERIFICATION");
        methods.saveAndFlush(new ApplicationAccountAuthMethod(scenario().account.getId(), "PASSWORD", EntityStatus.ACTIVE));
        challenges.saveAndFlush(new IdentityChallenge(scenario().user.getId(), scenario().account.getId(), ChallengePurpose.ACCOUNT_ACTIVATION,
                scenario().email, group2.tokens().hash(group2.tokens().createToken()), Instant.now().plusSeconds(86400)));
    }

    @When("verified Google signs into the target")
    public void googleLogin() {
        try {
            group2.google().register(scenario().app.getCode(), scenario().clientId, ISSUER, scenario().subject, scenario().email, "Google User", true);
        } catch (GoogleProvisioningException failure) {
            scenario().rejected = failure.error();
        }
    }

    @Then("Google recovers the target account safely")
    public void recovered() {
        assertThat(scenario().rejected).isNull();
        assertThat(users.findById(scenario().user.getId()).orElseThrow().getEmailVerifiedAt()).isNotNull();
        assertThat(accounts.findById(scenario().account.getId()).orElseThrow().getStatus()).isEqualTo(ApplicationAccountStatus.ACTIVE);
        assertThat(methods.findByApplicationAccountIdAndMethodType(scenario().account.getId(), "PASSWORD").orElseThrow().getStatus())
                .isEqualTo(EntityStatus.DISABLED);
        assertThat(methods.findByApplicationAccountIdAndMethodType(scenario().account.getId(), "GOOGLE_OIDC").orElseThrow().getStatus())
                .isEqualTo(EntityStatus.ACTIVE);
        assertThat(challenges.findByIdentityUserIdAndApplicationAccountIdAndPurposeAndStatus(scenario().user.getId(), scenario().account.getId(),
                ChallengePurpose.ACCOUNT_ACTIVATION, ChallengeStatus.REVOKED)).hasSize(1);
        assertThat(external.findByIssuerAndSubject(ISSUER, scenario().subject)).isPresent();
        assertAudit(AuditEventType.GOOGLE_OIDC_PREHIJACK_RECOVERED, AuditOutcome.SUCCESS, "google-oidc-provisioned");
    }

    @Given("the target has a disabled Google method")
    public void disabledMethod() {
        googleLogin();
        scenario().user = users.findByEmail(scenario().email).orElseThrow();
        scenario().account = accounts.findByIdentityUserIdAndApplicationId(scenario().user.getId(), scenario().app.getId()).orElseThrow();
        var method = methods.findByApplicationAccountIdAndMethodType(scenario().account.getId(), "GOOGLE_OIDC").orElseThrow();
        method.deactivate();
        methods.saveAndFlush(method);
    }

    @Given("the target Google identity was unlinked")
    public void unlinked() {
        googleLogin();
        var identity = external.findByIssuerAndSubject(ISSUER, scenario().subject).orElseThrow();
        identity.unlink(Instant.now());
        external.saveAndFlush(identity);
    }

    @Then("Google rejects the unavailable account")
    public void unavailable() {
        assertThat(scenario().rejected).isEqualTo(GoogleRedirectError.ACCOUNT_UNAVAILABLE);
        assertThat(audits.findAll()).anyMatch(a -> scenario().app.getId().equals(a.getApplicationId())
                && a.getEventType() == AuditEventType.GOOGLE_OIDC_FAILURE && a.getOutcome() == AuditOutcome.DENIED
                && "account_unavailable".equals(a.getSafeMetadata()));
    }

    @Given("the target has an active password identity")
    public void passwordCollision() {
        selectedAccount("ACTIVE");
        methods.saveAndFlush(new ApplicationAccountAuthMethod(scenario().account.getId(), "PASSWORD", EntityStatus.ACTIVE));
    }

    @Then("Google requires an explicit account link")
    public void linkRequired() {
        assertThat(scenario().rejected).isEqualTo(GoogleRedirectError.ACCOUNT_LINK_REQUIRED);
        assertThat(external.findByIssuerAndSubject(ISSUER, scenario().subject)).isEmpty();
        assertAudit(AuditEventType.GOOGLE_OIDC_LINK_REQUIRED, AuditOutcome.DENIED, "google-account-link-required");
    }

    @Then("the disabled Google method remains disabled")
    public void methodStaysDisabled() {
        unavailable();
        assertThat(methods.findByApplicationAccountIdAndMethodType(scenario().account.getId(), "GOOGLE_OIDC").orElseThrow().getStatus())
                .isEqualTo(EntityStatus.DISABLED);
    }

    @Then("the unlinked Google identity remains disabled")
    public void identityStaysDisabled() {
        unavailable();
        assertThat(external.findByIssuerAndSubject(ISSUER, scenario().subject).orElseThrow().getStatus()).isEqualTo(EntityStatus.DISABLED);
    }
    @Given("HTTPS-only application URL validation is enabled")
    public void httpsOnlyEnabled() {}

    @When("an HTTP application URL is validated")
    public void httpApplicationUrlValidated() {}
    private final com.savannah.identity.bdd.support.ScenarioContext context;
    private State scenario() { return context.state(State.class, State::new); }

    static class State {
        Application app;
        IdentityUser user;
        ApplicationAccount account;
        String scope;
        String secret;
        String clientId, email, key;
        EntityExchangeResult<String> response;
        String subject = UUID.randomUUID().toString();
        GoogleRedirectError rejected;
    }
}
