package com.savannah.identity.bdd;
import static org.assertj.core.api.Assertions.assertThat;
import com.savannah.identity.bdd.support.RecordingJavaMailSender;
import com.savannah.identity.entity.*;
import com.savannah.identity.repository.*;
import io.cucumber.java.en.*;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.client.RestTestClient;
public class IdentityPlatformSteps {
    public IdentityPlatformSteps(RestTestClient client, RecordingJavaMailSender mail, JdbcTemplate jdbc, IdentityUserRepository users, ApplicationRepository applications, ApplicationAccountRepository accounts, com.savannah.identity.bdd.support.PlatformSettings settings) {
        this.context = settings.context();
        this.client = client;
        this.mail = mail;
        this.jdbc = jdbc;
        this.users = users;
        this.applications = applications;
        this.accounts = accounts;
        this.adminEmail = settings.environment().getRequiredProperty("identity.bootstrap.admin-email", String.class);
    }

    private static final String ADMIN_PASSWORD="Initial-Console-Password-2026!";
    private static final String SERVICE_USER_EMAIL="service.user@identity.test";
    private static final String SERVICE_USER_PASSWORD="Service-User-Password-2026!";
    private static final String ROLLBACK_EMAIL="rollback@identity.test";
    private final RestTestClient client;
    private final RecordingJavaMailSender mail;
    private final JdbcTemplate jdbc;
    private final IdentityUserRepository users;
    private final ApplicationRepository applications;
    private final ApplicationAccountRepository accounts;
    private final String adminEmail;




    @Given("the service has bootstrapped only the console and its fixed roles")
    public void verifyBootstrap() {
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM APPLICATION WHERE CODE='IDENTITY_CONSOLE'",Integer.class)).isEqualTo(1);
        assertThat(jdbc.queryForObject("SELECT CODE FROM APPLICATION WHERE CODE='IDENTITY_CONSOLE'",String.class)).isEqualTo("IDENTITY_CONSOLE");
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM IDENTITY_ROLE",Integer.class)).isEqualTo(2);
        assertThat(users.findByEmail(adminEmail)).isPresent();
        IdentityUser admin=users.findByEmail(adminEmail).orElseThrow();
        Application console=applications.findByCode("IDENTITY_CONSOLE").orElseThrow();
        assertThat(console.getLoginUrl()).isEqualTo("https://localhost:3000/login");
        assertThat(console.getActivationUrl()).isEqualTo("https://localhost:3000/activate");
        assertThat(console.getPasswordResetUrl()).isEqualTo("https://localhost:3000/reset-password");
        ApplicationAccount account=accounts.findByIdentityUserIdAndApplicationId(admin.getId(),console.getId()).orElseThrow();
        assertThat(account.getStatus()).isEqualTo(ApplicationAccountStatus.PENDING_VERIFICATION);
        verifyBootstrapDetails0();
    }
    private void verifyBootstrapDetails0() {
        assertThat(mail.activationEmailSent()).isTrue();
        assertThat(mail.sentTo(adminEmail)).isTrue();
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM REVINFO",Integer.class)).isPositive();
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM IDENTITY_AUDIT_EVENT WHERE EVENT_TYPE='USER_CREATED'",Integer.class)).isPositive();
        scenario().currentToken=tokenFrom(mail.latestMessageTo(adminEmail).getText());

    }

    @When("the administrator redeems the activation link with the initial password")
    public void activateAdmin() {
        var result=client.post().uri("/api/v1/public/activations").headers(h -> BrowserRequests.csrf(client, h)).contentType(MediaType.APPLICATION_JSON)
            .body(Map.of("token",scenario().currentToken,"newPassword",ADMIN_PASSWORD)).exchange();
        scenario().lastStatus=result.returnResult(String.class).getStatus().value();
        assertThat(scenario().lastStatus).isEqualTo(200);
    }
    @Then("the administrator authenticates using the database-backed console account")
    public void adminCanAuthenticate() {
        client.get().uri("/api/v1/users/me").headers(h->BrowserRequests.console(client, h, adminEmail, ADMIN_PASSWORD)).exchange().expectStatus().isOk();
    }
    @When("the administrator creates and updates an application with its own browser URLs")
    public void createAndUpdateApplicationUrls() {
        var created = client.post().uri("/api/v1/applications").headers(h -> BrowserRequests.console(client, h, adminEmail, ADMIN_PASSWORD))
                .contentType(MediaType.APPLICATION_JSON).body(applicationRequest("KOSHBASE", "https://koshbase.savannah.com"))
                .exchange().returnResult(String.class);
        assertThat(created.getStatus().value()).isEqualTo(200);
        assertThat(created.getResponseBody()).contains("https://koshbase.savannah.com/login");
        var listed = client.get().uri("/api/v1/applications").headers(h -> BrowserRequests.console(client, h, adminEmail, ADMIN_PASSWORD))
                .exchange().returnResult(String.class);
        assertThat(listed.getStatus().value()).isEqualTo(200);
        assertThat(listed.getResponseBody()).contains("https://koshbase.savannah.com/activate", "https://koshbase.savannah.com/reset-password");
        createAndUpdateApplicationUrlsDetails1();
    }
    private void createAndUpdateApplicationUrlsDetails1() {
        int before = jdbc.queryForObject("SELECT COUNT(*) FROM APPLICATION_AUDIT WHERE CODE='KOSHBASE'", Integer.class);
        var updated = client.patch().uri("/api/v1/applications/KOSHBASE").headers(h -> BrowserRequests.console(client, h, adminEmail, ADMIN_PASSWORD))
                .contentType(MediaType.APPLICATION_JSON).body(Map.of("name", "KoshBase", "status", "ACTIVE", "googleOidcEnabled", false,
                        "loginUrl", "https://koshbase.savannah.com/sign-in", "activationUrl", "https://koshbase.savannah.com/activate-account",
                        "passwordResetUrl", "https://koshbase.savannah.com/forgot-password"))
                .exchange().returnResult(String.class);
        assertThat(updated.getStatus().value()).isEqualTo(200);
        assertThat(updated.getResponseBody()).contains("https://koshbase.savannah.com/sign-in");
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM APPLICATION_AUDIT WHERE CODE='KOSHBASE'", Integer.class)).isGreaterThan(before);

    }


    @Then("invalid or unknown application URL fields are rejected as problem details")
    public void rejectInvalidApplicationUrls() {
        Map<String, Object> valid = applicationRequest("URLCHECK", "https://urlcheck.savannah.com");
        rejectInvalidApplicationUrlsDetails2(valid);
    }
    private void rejectInvalidApplicationUrlsDetails2(Map<String, Object> valid) {
        for (String invalidUrl : new String[] {"", "not-a-url", "ftp://urlcheck.savannah.com/login",
                "https://urlcheck.savannah.com/login#fragment", "https://user:pass@urlcheck.savannah.com/login",
                "https://urlcheck.savannah.com/bad path"}) {
            Map<String, Object> body = new java.util.HashMap<>(valid);
            body.put("loginUrl", invalidUrl);
            var response = client.post().uri("/api/v1/applications").headers(h -> BrowserRequests.console(client, h, adminEmail, ADMIN_PASSWORD))
                    .contentType(MediaType.APPLICATION_JSON).body(body).exchange().returnResult(String.class);
            assertThat(response.getStatus().value()).isEqualTo(400);
            assertThat(response.getResponseHeaders().getContentType().toString()).startsWith("application/problem+json");
            assertThat(response.getResponseBody()).contains("\"title\"", "\"status\":400", "error.validation");
        }
        Map<String, Object> unknown = new java.util.HashMap<>(valid);
        unknown.put("unrecognized", true);
        var response = client.post().uri("/api/v1/applications").headers(h -> BrowserRequests.console(client, h, adminEmail, ADMIN_PASSWORD))
                .contentType(MediaType.APPLICATION_JSON).body(unknown).exchange().returnResult(String.class);
        assertThat(response.getStatus().value()).isEqualTo(400);

    }


    private Map<String, Object> applicationRequest(String code, String host) {
        return Map.of("code", code, "name", code + " application", "loginUrl", host + "/login",
                "activationUrl", host + "/activate", "passwordResetUrl", host + "/reset-password");
    }
    @Then("the administrator can inspect the user's Envers revision history")
    public void inspectAuditHistory() {
        IdentityUser admin=users.findByEmail(adminEmail).orElseThrow();
        client.get().uri("/api/v1/admin/users/{id}/history",admin.getId())
            .headers(h->BrowserRequests.console(client, h, adminEmail, ADMIN_PASSWORD)).exchange().expectStatus().isOk();
    }
    @Then("the consumed activation token cannot be replayed")
    public void replayConsumedToken() {
        client.post().uri("/api/v1/public/activations").headers(h -> BrowserRequests.csrf(client, h)).contentType(MediaType.APPLICATION_JSON)
            .body(Map.of("token",scenario().currentToken,"newPassword",ADMIN_PASSWORD)).exchange().expectStatus().isBadRequest();
    }
    @When("the administrator submits a password field during console user creation")
    public void submitsPasswordField() {
        var response=client.post().uri("/api/v1/admin/users").headers(h->BrowserRequests.console(client, h, adminEmail, ADMIN_PASSWORD))
            .contentType(MediaType.APPLICATION_JSON)
            .body(Map.of("email","password-field@identity.test","displayName","No Password","password","must-not-be-accepted"))
            .exchange();
        scenario().lastStatus=response.returnResult(String.class).getStatus().value();
    }
    @Then("the password-bearing creation request is rejected without creating the account")
    public void passwordBearingRequestRejected() {
        assertThat(scenario().lastStatus).isEqualTo(400);
        assertThat(users.findByEmail("password-field@identity.test")).isEmpty();
    }
    @When("the administrator creates a console user and the user activates the account")
    public void createAndActivateServiceUser() {
        var created=client.post().uri("/api/v1/admin/users").headers(h->BrowserRequests.console(client, h, adminEmail, ADMIN_PASSWORD))
            .contentType(MediaType.APPLICATION_JSON)
            .body(Map.of("email",SERVICE_USER_EMAIL,"displayName","Service User","role","IDENTITY_SERVICE_USER")).exchange();
        assertThat(created.returnResult(String.class).getStatus().value()).isEqualTo(202);
        assertThat(mail.latestMessage().getTo()).contains(SERVICE_USER_EMAIL);
        String token=tokenFrom(mail.latestMessage().getText());
        var activated=client.post().uri("/api/v1/public/activations").headers(h -> BrowserRequests.csrf(client, h)).contentType(MediaType.APPLICATION_JSON)
            .body(Map.of("token",token,"newPassword",SERVICE_USER_PASSWORD)).exchange();
        assertThat(activated.returnResult(String.class).getStatus().value()).isEqualTo(200);
    }
    @Then("the console user can manage applications but cannot create users")
    public void serviceUserRbac() {
        var created = client.post().uri("/api/v1/applications").headers(h->BrowserRequests.console(client, h, SERVICE_USER_EMAIL, SERVICE_USER_PASSWORD))
            .contentType(MediaType.APPLICATION_JSON).body(Map.of("code","SAVANNAH","name","Savannah ERP",
                "loginUrl","https://savannah.savannah.test/login","activationUrl","https://savannah.savannah.test/activate",
                "passwordResetUrl","https://savannah.savannah.test/reset-password"))
            .exchange().returnResult(String.class);
        assertThat(created.getStatus().value()).isEqualTo(200);
        assertThat(created.getResponseBody()).contains("https://savannah.savannah.test/login");
        client.patch().uri("/api/v1/applications/SAVANNAH").headers(h->BrowserRequests.console(client, h, SERVICE_USER_EMAIL, SERVICE_USER_PASSWORD))
            .contentType(MediaType.APPLICATION_JSON).body(Map.of("name","Savannah ERP Application","status","ACTIVE","googleOidcEnabled",false,
                "loginUrl","https://savannah.savannah.test/login-v2","activationUrl","https://savannah.savannah.test/activate-v2",
                "passwordResetUrl","https://savannah.savannah.test/reset-v2"))
            .exchange().expectStatus().isOk();
        client.post().uri("/api/v1/admin/users").headers(h->BrowserRequests.console(client, h, SERVICE_USER_EMAIL, SERVICE_USER_PASSWORD))
            .contentType(MediaType.APPLICATION_JSON).body(Map.of("email","forbidden@identity.test","displayName","Forbidden User"))
            .exchange().expectStatus().isForbidden();
    }

    @When("a mail delivery failure occurs while an administrator creates a user")
    public void simulateMailFailure() {
        mail.failNextSend();
        var result=client.post().uri("/api/v1/admin/users").headers(h->BrowserRequests.console(client, h, adminEmail, ADMIN_PASSWORD))
            .contentType(MediaType.APPLICATION_JSON)
            .body(Map.of("email",ROLLBACK_EMAIL,"displayName","Rollback User","role","IDENTITY_SERVICE_USER")).exchange();
        scenario().lastStatus=result.returnResult(String.class).getStatus().value();
    }
    @Then("the identity is committed with delivery pending")
    public void verifyMailRollback() {
        assertThat(scenario().lastStatus).isEqualTo(202);
        assertThat(users.findByEmail(ROLLBACK_EMAIL)).isPresent();
        assertThat(mail.activationEmailSent()).isFalse();
    }
    @When("the administrator creates a user with mixed-case email and a valid E.164 mobile number")
    public void createMixedCaseEmail() {
        scenario().lastStatus=client.post().uri("/api/v1/admin/users").headers(h->BrowserRequests.console(client, h, adminEmail, ADMIN_PASSWORD))
            .contentType(MediaType.APPLICATION_JSON)
            .body(Map.of("email","Mixed.Case@Identity.Test","displayName","Mixed Case","mobileNumber","+919876543210"))
            .exchange().returnResult(String.class).getStatus().value();
    }
    @Then("the original email casing is preserved and case-insensitive duplicates and invalid input are rejected")
    public void assertEmailAndMobileRules() {
        assertThat(scenario().lastStatus).isEqualTo(202);
        assertThat(users.findByEmail("mixed.case@identity.test").orElseThrow().getEmail()).isEqualTo("Mixed.Case@Identity.Test");
        client.post().uri("/api/v1/admin/users").headers(h->BrowserRequests.console(client, h, adminEmail, ADMIN_PASSWORD))
            .contentType(MediaType.APPLICATION_JSON).body(Map.of("email","mixed.case@identity.test","displayName","Duplicate"))
            .exchange().expectStatus().is4xxClientError();
        client.post().uri("/api/v1/admin/users").headers(h->BrowserRequests.console(client, h, adminEmail, ADMIN_PASSWORD))
            .contentType(MediaType.APPLICATION_JSON).body(Map.of("email"," mixed@identity.test ","displayName","Whitespace"))
            .exchange().expectStatus().isBadRequest();
        client.post().uri("/api/v1/admin/users").headers(h->BrowserRequests.console(client, h, adminEmail, ADMIN_PASSWORD))
            .contentType(MediaType.APPLICATION_JSON).body(Map.of("email","mobile-invalid@identity.test","displayName","Invalid Mobile","mobileNumber","12345"))
            .exchange().expectStatus().isBadRequest();
    }
    @When("the resend endpoint is called for an unknown email")
    public void resendUnknownEmail() {
        var response=client.post().uri("/api/v1/public/activations/resend").headers(h -> BrowserRequests.csrf(client, h)).contentType(MediaType.APPLICATION_JSON)
            .body(Map.of("email","unknown@identity.test","applicationCode","SAVANNAH")).exchange().returnResult(String.class);
        scenario().lastStatus=response.getStatus().value();
        scenario().capturedResponse=response.getResponseBody();
    }
    @Then("the response is accepted without revealing whether the email exists")
    public void genericResendAccepted() {
        assertThat(scenario().lastStatus).isEqualTo(202);
        assertThat(scenario().capturedResponse).contains("success.activation.resent");
        assertThat(scenario().capturedResponse).doesNotContain("unknown@identity.test");
    }
    @When("an invalid activation link is submitted with Hindi selected")
    public void submitInvalidHindiActivation() {
        var result=client.post().uri("/api/v1/public/activations").headers(h -> BrowserRequests.csrf(client, h)).header("Accept-Language","hi")
            .contentType(MediaType.APPLICATION_JSON).body(Map.of("token","tampered-token","newPassword",ADMIN_PASSWORD))
            .exchange().returnResult(String.class);
        scenario().lastStatus=result.getStatus().value();
        scenario().capturedResponse=result.getResponseBody();
    }
    @Then("the validation problem response is localized in Hindi")
    public void assertHindiValidation() {
        assertThat(scenario().lastStatus).isEqualTo(400);
        assertThat(scenario().capturedResponse).contains("अनुरोध").contains("errorCode");
    }
    private String tokenFrom(String body) {
        Matcher matcher=Pattern.compile("[?&]token=([^\\s&]+)").matcher(body);
        if(!matcher.find()) throw new IllegalStateException("Activation URL was not captured in BDD mail message");
        return java.net.URLDecoder.decode(matcher.group(1),java.nio.charset.StandardCharsets.UTF_8);
    }
    private final com.savannah.identity.bdd.support.ScenarioContext context;

    private State scenario() { return context.state(State.class, State::new); }

    static class State {
        String currentToken;
        int lastStatus;
        String capturedResponse;
    }
}
