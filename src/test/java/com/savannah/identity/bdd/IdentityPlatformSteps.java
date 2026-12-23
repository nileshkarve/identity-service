package com.savannah.identity.bdd;
import static org.assertj.core.api.Assertions.assertThat;
import com.savannah.identity.bdd.support.RecordingJavaMailSender;
import com.savannah.identity.domain.*;
import com.savannah.identity.repository.*;
import io.cucumber.java.en.*;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.client.RestTestClient;
public class IdentityPlatformSteps {
    private static final String ADMIN_PASSWORD="Initial-Console-Password-2026!";
    private static final String SERVICE_USER_EMAIL="service.user@identity.test";
    private static final String SERVICE_USER_PASSWORD="Service-User-Password-2026!";
    private static final String ROLLBACK_EMAIL="rollback@identity.test";
    @Autowired RestTestClient client;
    @Autowired RecordingJavaMailSender mail;
    @Autowired JdbcTemplate jdbc;
    @Autowired IdentityUserRepository users;
    @Autowired ApplicationRepository applications;
    @Autowired ApplicationAccountRepository accounts;
    @Value("${identity.bootstrap.admin-email}") String adminEmail;
    private String currentToken;
    private int lastStatus;
    private String capturedResponse;

    @Given("the service has bootstrapped only the console and its fixed roles")
    public void verifyBootstrap() {
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM APPLICATION",Integer.class)).isEqualTo(1);
        assertThat(jdbc.queryForObject("SELECT CODE FROM APPLICATION",String.class)).isEqualTo("IDENTITY_CONSOLE");
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM IDENTITY_ROLE",Integer.class)).isEqualTo(2);
        assertThat(users.findByEmailIgnoreCase(adminEmail)).isPresent();
        IdentityUser admin=users.findByEmailIgnoreCase(adminEmail).orElseThrow();
        Application console=applications.findByCode("IDENTITY_CONSOLE").orElseThrow();
        ApplicationAccount account=accounts.findByIdentityUserIdAndApplicationId(admin.getId(),console.getId()).orElseThrow();
        assertThat(account.getStatus()).isEqualTo(ApplicationAccountStatus.PENDING_VERIFICATION);
        assertThat(mail.activationEmailSent()).isTrue();
        assertThat(mail.latestMessage().getTo()).contains(adminEmail);
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM REVINFO",Integer.class)).isPositive();
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM IDENTITY_AUDIT_EVENT WHERE EVENT_TYPE='USER_CREATED'",Integer.class)).isPositive();
        currentToken=tokenFrom(mail.latestMessage().getText());
    }
    @When("the administrator redeems the activation link with the initial password")
    public void activateAdmin() {
        var result=client.post().uri("/bdd/api/v1/public/activations").contentType(MediaType.APPLICATION_JSON)
            .body(Map.of("token",currentToken,"newPassword",ADMIN_PASSWORD)).exchange();
        lastStatus=result.returnResult(String.class).getStatus().value();
        assertThat(lastStatus).isEqualTo(200);
    }
    @Then("the administrator authenticates using the database-backed console account")
    public void adminCanAuthenticate() {
        client.get().uri("/bdd/api/v1/users/me").headers(h->h.setBasicAuth(adminEmail,ADMIN_PASSWORD)).exchange().expectStatus().isOk();
    }
    @Then("the administrator can inspect the user's Envers revision history")
    public void inspectAuditHistory() {
        IdentityUser admin=users.findByEmailIgnoreCase(adminEmail).orElseThrow();
        client.get().uri("/bdd/api/v1/admin/users/{id}/history",admin.getId())
            .headers(h->h.setBasicAuth(adminEmail,ADMIN_PASSWORD)).exchange().expectStatus().isOk();
    }
    @Then("the consumed activation token cannot be replayed")
    public void replayConsumedToken() {
        client.post().uri("/bdd/api/v1/public/activations").contentType(MediaType.APPLICATION_JSON)
            .body(Map.of("token",currentToken,"newPassword",ADMIN_PASSWORD)).exchange().expectStatus().isBadRequest();
    }
    @When("the administrator submits a password field during console user creation")
    public void submitsPasswordField() {
        var response=client.post().uri("/bdd/api/v1/admin/users").headers(h->h.setBasicAuth(adminEmail,ADMIN_PASSWORD))
            .contentType(MediaType.APPLICATION_JSON)
            .body(Map.of("email","password-field@identity.test","displayName","No Password","password","must-not-be-accepted"))
            .exchange();
        lastStatus=response.returnResult(String.class).getStatus().value();
    }
    @Then("the password-bearing creation request is rejected without creating the account")
    public void passwordBearingRequestRejected() {
        assertThat(lastStatus).isEqualTo(400);
        assertThat(users.findByEmailIgnoreCase("password-field@identity.test")).isEmpty();
    }
    @When("the administrator creates a console user and the user activates the account")
    public void createAndActivateServiceUser() {
        var created=client.post().uri("/bdd/api/v1/admin/users").headers(h->h.setBasicAuth(adminEmail,ADMIN_PASSWORD))
            .contentType(MediaType.APPLICATION_JSON)
            .body(Map.of("email",SERVICE_USER_EMAIL,"displayName","Service User","role","IDENTITY_SERVICE_USER")).exchange();
        assertThat(created.returnResult(String.class).getStatus().value()).isEqualTo(202);
        assertThat(mail.latestMessage().getTo()).contains(SERVICE_USER_EMAIL);
        String token=tokenFrom(mail.latestMessage().getText());
        var activated=client.post().uri("/bdd/api/v1/public/activations").contentType(MediaType.APPLICATION_JSON)
            .body(Map.of("token",token,"newPassword",SERVICE_USER_PASSWORD)).exchange();
        assertThat(activated.returnResult(String.class).getStatus().value()).isEqualTo(200);
    }
    @Then("the console user can manage applications but cannot create users")
    public void serviceUserRbac() {
        client.post().uri("/bdd/api/v1/applications").headers(h->h.setBasicAuth(SERVICE_USER_EMAIL,SERVICE_USER_PASSWORD))
            .contentType(MediaType.APPLICATION_JSON).body(Map.of("code","SAVANNAH","name","Savannah ERP"))
            .exchange().expectStatus().isOk();
        client.patch().uri("/bdd/api/v1/applications/SAVANNAH").headers(h->h.setBasicAuth(SERVICE_USER_EMAIL,SERVICE_USER_PASSWORD))
            .contentType(MediaType.APPLICATION_JSON).body(Map.of("name","Savannah ERP Application","status","ACTIVE"))
            .exchange().expectStatus().isOk();
        client.post().uri("/bdd/api/v1/admin/users").headers(h->h.setBasicAuth(SERVICE_USER_EMAIL,SERVICE_USER_PASSWORD))
            .contentType(MediaType.APPLICATION_JSON).body(Map.of("email","forbidden@identity.test","displayName","Forbidden User"))
            .exchange().expectStatus().isForbidden();
    }
    @When("a mail delivery failure occurs while an administrator creates a user")
    public void simulateMailFailure() {
        mail.failNextSend();
        var result=client.post().uri("/bdd/api/v1/admin/users").headers(h->h.setBasicAuth(adminEmail,ADMIN_PASSWORD))
            .contentType(MediaType.APPLICATION_JSON)
            .body(Map.of("email",ROLLBACK_EMAIL,"displayName","Rollback User","role","IDENTITY_SERVICE_USER")).exchange();
        lastStatus=result.returnResult(String.class).getStatus().value();
    }
    @Then("the failed registration leaves no orphaned identity or activation email")
    public void verifyMailRollback() {
        assertThat(lastStatus).isEqualTo(500);
        assertThat(users.findByEmailIgnoreCase(ROLLBACK_EMAIL)).isEmpty();
        assertThat(mail.activationEmailSent()).isFalse();
    }
    @When("the administrator creates a user with mixed-case email and a valid E.164 mobile number")
    public void createMixedCaseEmail() {
        lastStatus=client.post().uri("/bdd/api/v1/admin/users").headers(h->h.setBasicAuth(adminEmail,ADMIN_PASSWORD))
            .contentType(MediaType.APPLICATION_JSON)
            .body(Map.of("email","Mixed.Case@Identity.Test","displayName","Mixed Case","mobileNumber","+919876543210"))
            .exchange().returnResult(String.class).getStatus().value();
    }
    @Then("the original email casing is preserved and case-insensitive duplicates and invalid input are rejected")
    public void assertEmailAndMobileRules() {
        assertThat(lastStatus).isEqualTo(202);
        assertThat(users.findByEmailIgnoreCase("mixed.case@identity.test").orElseThrow().getEmail()).isEqualTo("Mixed.Case@Identity.Test");
        client.post().uri("/bdd/api/v1/admin/users").headers(h->h.setBasicAuth(adminEmail,ADMIN_PASSWORD))
            .contentType(MediaType.APPLICATION_JSON).body(Map.of("email","mixed.case@identity.test","displayName","Duplicate"))
            .exchange().expectStatus().is4xxClientError();
        client.post().uri("/bdd/api/v1/admin/users").headers(h->h.setBasicAuth(adminEmail,ADMIN_PASSWORD))
            .contentType(MediaType.APPLICATION_JSON).body(Map.of("email"," mixed@identity.test ","displayName","Whitespace"))
            .exchange().expectStatus().isBadRequest();
        client.post().uri("/bdd/api/v1/admin/users").headers(h->h.setBasicAuth(adminEmail,ADMIN_PASSWORD))
            .contentType(MediaType.APPLICATION_JSON).body(Map.of("email","mobile-invalid@identity.test","displayName","Invalid Mobile","mobileNumber","12345"))
            .exchange().expectStatus().isBadRequest();
    }
    @When("the resend endpoint is called for an unknown email")
    public void resendUnknownEmail() {
        var response=client.post().uri("/bdd/api/v1/public/activations/resend").contentType(MediaType.APPLICATION_JSON)
            .body(Map.of("email","unknown@identity.test","applicationCode","SAVANNAH")).exchange().returnResult(String.class);
        lastStatus=response.getStatus().value(); capturedResponse=response.getResponseBody();
    }
    @Then("the response is accepted without revealing whether the email exists")
    public void genericResendAccepted() {
        assertThat(lastStatus).isEqualTo(202);
        assertThat(capturedResponse).contains("success.activation.resent");
        assertThat(capturedResponse).doesNotContain("unknown@identity.test");
    }
    @When("an invalid activation link is submitted with Hindi selected")
    public void submitInvalidHindiActivation() {
        var result=client.post().uri("/bdd/api/v1/public/activations").header("Accept-Language","hi")
            .contentType(MediaType.APPLICATION_JSON).body(Map.of("token","tampered-token","newPassword",ADMIN_PASSWORD))
            .exchange().returnResult(String.class);
        lastStatus=result.getStatus().value(); capturedResponse=result.getResponseBody();
    }
    @Then("the validation problem response is localized in Hindi")
    public void assertHindiValidation() {
        assertThat(lastStatus).isEqualTo(400);
        assertThat(capturedResponse).contains("अनुरोध").contains("errorCode");
    }
    private String tokenFrom(String body) {
        Matcher matcher=Pattern.compile("[?&]token=([^\\s&]+)").matcher(body);
        if(!matcher.find()) throw new IllegalStateException("Activation URL was not captured in BDD mail message");
        return java.net.URLDecoder.decode(matcher.group(1),java.nio.charset.StandardCharsets.UTF_8);
    }
}