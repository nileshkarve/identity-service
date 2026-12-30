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
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.web.servlet.client.RestTestClient;
import org.springframework.test.web.servlet.client.EntityExchangeResult;
import static org.assertj.core.api.Assertions.*;

public class TrackAEdgeSteps {
    @Autowired ApplicationRepository apps;
    @Autowired ApplicationOauthClientRepository clients;
    @Autowired IdentityUserRepository users;
    @Autowired ApplicationAccountRepository accounts;
    @Autowired ApplicationAccountAuthMethodRepository methods;
    @Autowired ApplicationPasswordCredentialRepository credentials;
    @Autowired IdentityChallengeRepository challenges;
    @Autowired ExternalIdentityRepository external;
    @Autowired IdentityAuditEventRepository audits;
    @Autowired RecordingJavaMailSender mail;
    @Autowired RestTestClient http;
    @Autowired JdbcTemplate jdbc;
    @Autowired PasswordEncoder encoder;
    @Autowired GoogleOidcRegistrationService google;
    Application app;
    IdentityUser user;
    ApplicationAccount account;
    String clientId, email, key;
    EntityExchangeResult<String> response;

    @Given("a target application for edge flows")
    public void target() {
        String suffix = UUID.randomUUID().toString().replace("-", "");
        String host = "kosh-" + suffix + ".savannah.test";
        app = apps.saveAndFlush(new Application("KOSH_" + suffix.substring(0,8).toUpperCase(), "Kosh",
                "https://" + host + "/login", "https://" + host + "/activate?source=app",
                "https://" + host + "/reset?source=app"));
        app.setGoogleOidcEnabled(true);
        app = apps.saveAndFlush(app);
        clientId = "bff-" + suffix + "@service.test";
        clients.saveAndFlush(new ApplicationOauthClient(app.getId(), clientId, "CONFIDENTIAL_BFF", "openid,email"));
        var caller = users.saveAndFlush(new IdentityUser(clientId, "BFF", null));
        var console = apps.findByCode("IDENTITY_CONSOLE").orElseThrow();
        var ca = accounts.saveAndFlush(new ApplicationAccount(caller.getId(), console.getId(), ApplicationAccountStatus.ACTIVE, Instant.now()));
        methods.saveAndFlush(new ApplicationAccountAuthMethod(ca.getId(), "PASSWORD", EntityStatus.ACTIVE));
        credentials.saveAndFlush(new ApplicationPasswordCredential(ca.getId(), encoder.encode("BFF-Caller-Password-123"), Instant.now()));
        email = "edge-" + suffix + "@identity.test";
        key = UUID.randomUUID().toString();
        mail.clear();
    }

    private void register() {
        response = http.post().uri("/internal/v1/application-accounts")
                .headers(h -> { h.setBasicAuth(clientId, "BFF-Caller-Password-123"); h.set("Idempotency-Key", key); })
                .contentType(MediaType.APPLICATION_JSON)
                .body(Map.of("email", email, "displayName", "Edge User", "authMethod", "PASSWORD"))
                .exchange().returnResult(String.class);
    }

    @When("the target BFF registers the user")
    public void submit() { register(); }
    @Then("the target activation email is sent")
    public void activationSent() {
        assertThat(response.getStatus().value()).isEqualTo(202);
        assertThat(mail.messageCount()).isEqualTo(1);
        assertThat(mail.latestMessage().getText()).contains(app.getActivationUrl() + "&token=");
        user = users.findByEmail(email).orElseThrow();
        account = accounts.findByIdentityUserIdAndApplicationId(user.getId(), app.getId()).orElseThrow();
    }
    @When("the target BFF submits a new registration key")
    public void newKey() { key = UUID.randomUUID().toString(); register(); }
    @Then("the registration is rate limited without another email")
    public void limited() {
        assertThat(response.getStatus().value()).isEqualTo(429);
        assertThat(Long.parseLong(response.getResponseHeaders().getFirst("Retry-After"))).isPositive();
        assertThat(response.getResponseBody()).contains("registration_cooldown");
        assertThat(mail.messageCount()).isEqualTo(1);
        assertThat(challenges.findFirstByApplicationAccountIdAndPurposeOrderByCreatedAtDesc(account.getId(),
                ChallengePurpose.ACCOUNT_ACTIVATION).orElseThrow().getStatus()).isEqualTo(ChallengeStatus.ACTIVE);
    }
    @When("the activation cooldown has elapsed and the target BFF registers again")
    public void elapsed() {
        jdbc.update("UPDATE IDENTITY_CHALLENGE SET CREATED_AT = ? WHERE TARGET_EMAIL = ?",
                java.sql.Timestamp.from(Instant.now().minusSeconds(120)), email);
        newKey();
    }
    @Then("the old challenge is revoked and a fresh target email is sent")
    public void refreshed() {
        assertThat(response.getStatus().value()).isEqualTo(202);
        assertThat(mail.messageCount()).isEqualTo(2);
        var all = challenges.findByIdentityUserIdAndApplicationAccountIdAndPurposeAndStatus(user.getId(), account.getId(),
                ChallengePurpose.ACCOUNT_ACTIVATION, ChallengeStatus.REVOKED);
        assertThat(all).hasSize(1);
        assertThat(challenges.findByIdentityUserIdAndApplicationAccountIdAndPurposeAndStatus(user.getId(), account.getId(),
                ChallengePurpose.ACCOUNT_ACTIVATION, ChallengeStatus.ACTIVE)).hasSize(1);
    }

    @Given("the target application has a selected {string} account")
    public void selectedAccount(String status) {
        user = users.saveAndFlush(new IdentityUser(email, "Edge User", null));
        account = accounts.saveAndFlush(new ApplicationAccount(user.getId(), app.getId(), ApplicationAccountStatus.valueOf(status), Instant.now()));
    }
    @Given("the target global identity is {string}")
    public void globalStatus(String status) {
        user = new IdentityUser(email, "Edge User", null);
        user.changeStatus(EntityStatus.valueOf(status));
        user = users.saveAndFlush(user);
    }
    @Then("registration conflicts with a denied {string} audit")
    public void conflictAudit(String reason) {
        assertThat(response.getStatus().value()).isEqualTo(409);
        assertAudit(AuditEventType.REGISTRATION, AuditOutcome.DENIED, reason);
    }
    private void assertAudit(AuditEventType type, AuditOutcome outcome, String reason) {
        assertThat(audits.findAll()).anyMatch(a -> app.getId().equals(a.getApplicationId())
                && a.getEventType() == type && a.getOutcome() == outcome && reason.equals(a.getSafeMetadata()));
    }
    @When("the target browser requests authorization")
    public void browser() { authorize("text/html"); }
    private void authorize(String accept) {
        response = http.get().uri("/oauth2/authorize?client_id={id}&response_type=code&code_challenge=abc&code_challenge_method=S256",
                clientId).header("Accept", accept).exchange().returnResult(String.class);
    }
    @Then("the target browser receives a signed continuation")
    public void continuation() {
        assertThat(response.getStatus().value()).isEqualTo(302);
        assertThat(response.getResponseHeaders().getFirst("Location")).isEqualTo(app.getLoginUrl());
        assertThat(response.getResponseHeaders().get("Set-Cookie")).anyMatch(c ->
                c.startsWith("APPCTX_CONT_" + app.getCode() + "=") && c.contains("HttpOnly") && c.contains("Path=/bdd"));
        assertAudit(AuditEventType.AUTHENTICATION_FAILURE, AuditOutcome.DENIED, "application-session-required");
    }
    @When("the target API requests authorization")
    public void api() { authorize("application/json"); }
    @Then("the target API receives an authentication problem")
    public void apiProblem() {
        assertThat(response.getStatus().value()).isEqualTo(401);
        assertThat(response.getResponseHeaders().getContentType().toString()).contains("application/problem+json");
        assertThat(response.getResponseHeaders().getFirst("Location")).isNull();
        assertThat(response.getResponseBody()).contains(app.getCode());
    }
    @When("Google initiation is requested with application {string}")
    public void initiation(String code) {
        response = http.get().uri(code.isEmpty() ? "/oauth2/authorization/google" : "/oauth2/authorization/google?app=" + code)
                .exchange().returnResult(String.class);
    }
    @Then("Google initiation returns invalid application status {int}")
    public void invalidApp(int status) {
        assertThat(response.getStatus().value()).isEqualTo(status);
        assertThat(response.getResponseBody()).contains("invalid_application");
    }
    @Given("Google is disabled for the target application")
    public void disableGoogle() { app.setGoogleOidcEnabled(false); app = apps.saveAndFlush(app); }
    @When("Google initiation is requested for the target")
    public void initiateTarget() { initiation(app.getCode()); }
    @Then("Google redirects to the disabled target login")
    public void disabledRedirect() {
        assertThat(response.getStatus().value()).isEqualTo(302);
        assertThat(response.getResponseHeaders().getFirst("Location")).isEqualTo(app.getLoginUrl() + "?error=google_oidc_disabled");
        assertAudit(AuditEventType.GOOGLE_OIDC_FAILURE, AuditOutcome.DENIED, "google_oidc_disabled");
    }
    @When("the activation is resent for the target")
    public void resend() {
        jdbc.update("UPDATE IDENTITY_CHALLENGE SET CREATED_AT = ? WHERE TARGET_EMAIL = ? AND STATUS = ?",
                java.sql.Timestamp.from(Instant.now().minusSeconds(120)), email, "ACTIVE");
        mail.clear();
        response = http.post().uri("/api/v1/public/activations/resend").contentType(MediaType.APPLICATION_JSON)
                .body(Map.of("email", email, "applicationCode", app.getCode())).exchange().returnResult(String.class);
    }
    @Then("the target resend email contains its activation URL")
    public void resendLink() {
        assertThat(response.getStatus().value()).isEqualTo(202);
        assertThat(mail.latestMessage().getText()).contains(app.getActivationUrl() + "&token=");
    }
    @Given("the target account is active for reset")
    public void resetAccount() { selectedAccount("ACTIVE"); }
    @When("a target password reset is requested")
    public void reset() {
        mail.clear();
        response = http.post().uri("/api/v1/public/password-resets").contentType(MediaType.APPLICATION_JSON)
                .body(Map.of("email", email, "applicationCode", app.getCode())).exchange().returnResult(String.class);
    }
    @Then("the target reset email contains its reset URL")
    public void resetLink() {
        assertThat(response.getStatus().value()).isEqualTo(202);
        assertThat(mail.latestMessage().getText()).contains(app.getPasswordResetUrl() + "&token=");
    }
    @When("the target activation URL is corrupted and registration is submitted")
    public void corruptActivation() {
        jdbc.update("UPDATE APPLICATION SET ACTIVATION_URL = ? WHERE CODE = ?", "not-a-url", app.getCode());
        register();
    }
    @When("the target reset URL is corrupted and reset is requested")
    public void corruptReset() {
        jdbc.update("UPDATE APPLICATION SET PASSWORD_RESET_URL = ? WHERE CODE = ?", "not-a-url", app.getCode());
        reset();
    }
    @Then("the invalid link fails closed without email")
    public void invalidLink() {
        assertThat(response.getStatus().value()).isEqualTo(422);
        assertThat(response.getResponseBody()).contains("application_link_invalid");
        assertThat(mail.messageCount()).isZero();
    }

    @Autowired ChallengeTokenService tokens;

    private static final String ISSUER = "http://localhost:9561";
    String subject = UUID.randomUUID().toString();
    GoogleRedirectError rejected;

    @Given("the target application is inactive")
    public void inactiveApp() {
        app.update("Kosh", EntityStatus.DISABLED, app.getLoginUrl(), app.getActivationUrl(), app.getPasswordResetUrl());
        app = apps.saveAndFlush(app);
    }

    @When("Google initiation is requested for an inactive target")
    public void inactiveInitiation() { initiation(app.getCode()); }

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
        methods.saveAndFlush(new ApplicationAccountAuthMethod(account.getId(), "PASSWORD", EntityStatus.ACTIVE));
        challenges.saveAndFlush(new IdentityChallenge(user.getId(), account.getId(), ChallengePurpose.ACCOUNT_ACTIVATION,
                email, tokens.hash(tokens.createToken()), Instant.now().plusSeconds(86400)));
    }

    @When("verified Google signs into the target")
    public void googleLogin() {
        try {
            google.register(app.getCode(), clientId, ISSUER, subject, email, "Google User", true);
        } catch (GoogleProvisioningException failure) {
            rejected = failure.error();
        }
    }

    @Then("Google recovers the target account safely")
    public void recovered() {
        assertThat(rejected).isNull();
        assertThat(users.findById(user.getId()).orElseThrow().getEmailVerifiedAt()).isNotNull();
        assertThat(accounts.findById(account.getId()).orElseThrow().getStatus()).isEqualTo(ApplicationAccountStatus.ACTIVE);
        assertThat(methods.findByApplicationAccountIdAndMethodType(account.getId(), "PASSWORD").orElseThrow().getStatus())
                .isEqualTo(EntityStatus.DISABLED);
        assertThat(methods.findByApplicationAccountIdAndMethodType(account.getId(), "GOOGLE_OIDC").orElseThrow().getStatus())
                .isEqualTo(EntityStatus.ACTIVE);
        assertThat(challenges.findByIdentityUserIdAndApplicationAccountIdAndPurposeAndStatus(user.getId(), account.getId(),
                ChallengePurpose.ACCOUNT_ACTIVATION, ChallengeStatus.REVOKED)).hasSize(1);
        assertThat(external.findByIssuerAndSubject(ISSUER, subject)).isPresent();
        assertAudit(AuditEventType.GOOGLE_OIDC_PREHIJACK_RECOVERED, AuditOutcome.SUCCESS, "google-oidc-provisioned");
    }

    @Given("the target has a disabled Google method")
    public void disabledMethod() {
        googleLogin();
        user = users.findByEmail(email).orElseThrow();
        account = accounts.findByIdentityUserIdAndApplicationId(user.getId(), app.getId()).orElseThrow();
        var method = methods.findByApplicationAccountIdAndMethodType(account.getId(), "GOOGLE_OIDC").orElseThrow();
        method.deactivate();
        methods.saveAndFlush(method);
    }

    @Given("the target Google identity was unlinked")
    public void unlinked() {
        googleLogin();
        var identity = external.findByIssuerAndSubject(ISSUER, subject).orElseThrow();
        identity.unlink(Instant.now());
        external.saveAndFlush(identity);
    }

    @Then("Google rejects the unavailable account")
    public void unavailable() {
        assertThat(rejected).isEqualTo(GoogleRedirectError.ACCOUNT_UNAVAILABLE);
        assertThat(audits.findAll()).anyMatch(a -> app.getId().equals(a.getApplicationId())
                && a.getEventType() == AuditEventType.GOOGLE_OIDC_FAILURE && a.getOutcome() == AuditOutcome.DENIED
                && "account_unavailable".equals(a.getSafeMetadata()));
    }

    @Given("the target has an active password identity")
    public void passwordCollision() {
        selectedAccount("ACTIVE");
        methods.saveAndFlush(new ApplicationAccountAuthMethod(account.getId(), "PASSWORD", EntityStatus.ACTIVE));
    }

    @Then("Google requires an explicit account link")
    public void linkRequired() {
        assertThat(rejected).isEqualTo(GoogleRedirectError.ACCOUNT_LINK_REQUIRED);
        assertThat(external.findByIssuerAndSubject(ISSUER, subject)).isEmpty();
        assertAudit(AuditEventType.GOOGLE_OIDC_LINK_REQUIRED, AuditOutcome.DENIED, "google-account-link-required");
    }

    @Then("the disabled Google method remains disabled")
    public void methodStaysDisabled() {
        unavailable();
        assertThat(methods.findByApplicationAccountIdAndMethodType(account.getId(), "GOOGLE_OIDC").orElseThrow().getStatus())
                .isEqualTo(EntityStatus.DISABLED);
    }

    @Then("the unlinked Google identity remains disabled")
    public void identityStaysDisabled() {
        unavailable();
        assertThat(external.findByIssuerAndSubject(ISSUER, subject).orElseThrow().getStatus()).isEqualTo(EntityStatus.DISABLED);
    }
}
