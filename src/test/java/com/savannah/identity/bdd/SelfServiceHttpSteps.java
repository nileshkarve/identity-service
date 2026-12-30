package com.savannah.identity.bdd;

import static org.assertj.core.api.Assertions.assertThat;

import com.savannah.identity.bdd.support.BddFixtures;
import com.savannah.identity.bdd.support.BddScenarioState;
import java.util.Map;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.client.RestTestClient;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;

public class SelfServiceHttpSteps {
    private static final String UPDATED_PASSWORD = "Changed-Console-Password-2026!";

    @Autowired private BddFixtures fixtures;
    @Autowired private BddScenarioState state;
    @Autowired private RestTestClient client;

    private int anonymousProfileStatus;
    private int profileReadStatus;
    private int languageUpdateStatus;
    private int invalidLanguageStatus;
    private int methodsStatus;
    private int foreignMethodsStatus;
    private int passwordChangeStatus;
    private int incorrectPasswordStatus;
    private int updatedPasswordProfileStatus;
    private String profileBody;
    private String methodsBody;
    private String sessionCookie;
    private String clearedSessionCookie;
    private int sessionLoginStatus;
    private int sessionRevokeStatus;
    private int missingSessionRevokeStatus;

    @When("the console user reads and updates their profile and lists authentication methods")
    public void readAndUpdateProfile() {
        anonymousProfileStatus = client.get().uri("/api/v1/users/me")
                .exchange().returnResult(String.class).getStatus().value();

        var profile = client.get().uri("/api/v1/users/me")
                .headers(headers -> headers.setBasicAuth(state.email(), state.password()))
                .exchange().returnResult(String.class);
        profileReadStatus = profile.getStatus().value();
        profileBody = profile.getResponseBody();

        languageUpdateStatus = client.patch().uri("/api/v1/users/me")
                .headers(headers -> headers.setBasicAuth(state.email(), state.password()))
                .contentType(MediaType.APPLICATION_JSON)
                .body(Map.of("preferredLanguage", "hi"))
                .exchange().returnResult(String.class).getStatus().value();
        invalidLanguageStatus = client.patch().uri("/api/v1/users/me")
                .headers(headers -> headers.setBasicAuth(state.email(), state.password()))
                .contentType(MediaType.APPLICATION_JSON)
                .body(Map.of("preferredLanguage", "fr"))
                .exchange().returnResult(String.class).getStatus().value();

        var methods = client.get()
                .uri("/api/v1/application-accounts/{accountId}/authentication-methods", state.account().getId())
                .headers(headers -> headers.setBasicAuth(state.email(), state.password()))
                .exchange().returnResult(String.class);
        methodsStatus = methods.getStatus().value();
        methodsBody = methods.getResponseBody();

        var otherAccount = fixtures.createActiveConsolePasswordAccount("other-console-http");
        foreignMethodsStatus = client.get()
                .uri("/api/v1/application-accounts/{accountId}/authentication-methods", otherAccount.account().getId())
                .headers(headers -> headers.setBasicAuth(state.email(), state.password()))
                .exchange().returnResult(String.class).getStatus().value();
    }

    @Then("profile and authentication-method responses enforce identity ownership and validation")
    public void profileResponsesAreScoped() {
        assertThat(anonymousProfileStatus).isEqualTo(401);
        assertThat(profileReadStatus).isEqualTo(200);
        assertThat(profileBody).contains(state.email(), "BDD Console User");
        assertThat(languageUpdateStatus).isEqualTo(200);
        assertThat(invalidLanguageStatus).isEqualTo(400);
        assertThat(methodsStatus).isEqualTo(200);
        assertThat(methodsBody).contains("PASSWORD");
        assertThat(foreignMethodsStatus).isEqualTo(403);
    }

    @When("the console user changes their password over HTTP")
    public void changePasswordOverHttp() {
        passwordChangeStatus = client.put()
                .uri("/api/v1/application-accounts/{accountId}/password", state.account().getId())
                .headers(headers -> headers.setBasicAuth(state.email(), state.password()))
                .contentType(MediaType.APPLICATION_JSON)
                .body(Map.of("currentPassword", state.password(), "newPassword", UPDATED_PASSWORD))
                .exchange().returnResult(String.class).getStatus().value();

        incorrectPasswordStatus = client.put()
                .uri("/api/v1/application-accounts/{accountId}/password", state.account().getId())
                .headers(headers -> headers.setBasicAuth(state.email(), UPDATED_PASSWORD))
                .contentType(MediaType.APPLICATION_JSON)
                .body(Map.of("currentPassword", "incorrect-current-password", "newPassword", state.password()))
                .exchange().returnResult(String.class).getStatus().value();

        updatedPasswordProfileStatus = client.get().uri("/api/v1/users/me")
                .headers(headers -> headers.setBasicAuth(state.email(), UPDATED_PASSWORD))
                .exchange().returnResult(String.class).getStatus().value();
    }

    @Then("the new password authenticates and an incorrect current password is rejected")
    public void newPasswordWorks() {
        assertThat(passwordChangeStatus).isEqualTo(204);
        assertThat(incorrectPasswordStatus).isEqualTo(401);
        assertThat(updatedPasswordProfileStatus).isEqualTo(200);
    }

    @When("the user logs in and revokes the application session over HTTP")
    public void loginAndRevokeSessionOverHttp() {
        var login = client.post().uri("/api/v1/authentication-sessions")
                .contentType(MediaType.APPLICATION_JSON)
                .body(Map.of("email", state.email(), "applicationCode", state.applicationCode(),
                        "password", state.password()))
                .exchange().returnResult(String.class);
        sessionLoginStatus = login.getStatus().value();
        sessionCookie = login.getResponseHeaders().getFirst("Set-Cookie");

        String cookiePair = sessionCookie == null ? "" : sessionCookie.split(";", 2)[0];
        var revoke = client.delete().uri("/api/v1/authentication-sessions?applicationCode={code}",
                        state.applicationCode())
                .header("Cookie", cookiePair)
                .exchange().returnResult(String.class);
        sessionRevokeStatus = revoke.getStatus().value();
        clearedSessionCookie = revoke.getResponseHeaders().getFirst("Set-Cookie");

        missingSessionRevokeStatus = client.delete()
                .uri("/api/v1/authentication-sessions?applicationCode={code}", state.applicationCode())
                .exchange().returnResult(String.class).getStatus().value();
    }

    @Then("the application session cookie is issued and cleared on revoke")
    public void sessionCookieIsIssuedAndCleared() {
        assertThat(sessionLoginStatus).isEqualTo(200);
        assertThat(sessionCookie).contains("APPCTX_" + state.applicationCode(), "HttpOnly", "Path=/bdd", "SameSite=Lax");
        assertThat(sessionCookie).doesNotContain("X-Application-Context");
        assertThat(sessionRevokeStatus).isEqualTo(200);
        assertThat(clearedSessionCookie).contains("APPCTX_" + state.applicationCode(), "Max-Age=0");
        assertThat(missingSessionRevokeStatus).isEqualTo(200);
    }
}
