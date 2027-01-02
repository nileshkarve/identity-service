package com.savannah.identity.bdd;
import lombok.RequiredArgsConstructor;

import static org.assertj.core.api.Assertions.assertThat;

import com.savannah.identity.bdd.support.BddFixtures;
import com.savannah.identity.bdd.support.ScenarioContext;
import java.util.Map;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.client.RestTestClient;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;

@RequiredArgsConstructor
public class SelfServiceHttpSteps {
    private static final String UPDATED_PASSWORD = "Changed-Console-Password-2026!";

    private final BddFixtures fixtures;
    private final ScenarioContext state;
    private final RestTestClient client;


















    @When("the console user reads and updates their profile and lists authentication methods")
    public void readAndUpdateProfile() {
        updateProfile();
        var methods = client.get()
                .uri("/api/v1/application-accounts/{accountId}/authentication-methods", state.account().getId())
                .headers(headers -> BrowserRequests.console(client, headers, state.email(), state.password()))
                .exchange().returnResult(String.class);
        scenario().methodsStatus = methods.getStatus().value();
        scenario().methodsBody = methods.getResponseBody();

        var otherAccount = fixtures.createActiveConsolePasswordAccount("other-console-http");
        scenario().foreignMethodsStatus = client.get()
                .uri("/api/v1/application-accounts/{accountId}/authentication-methods", otherAccount.account().getId())
                .headers(headers -> BrowserRequests.console(client, headers, state.email(), state.password()))
                .exchange().returnResult(String.class).getStatus().value();
    }

    private void updateProfile() {
        scenario().anonymousProfileStatus = client.get().uri("/api/v1/users/me")
                .exchange().returnResult(String.class).getStatus().value();

        var profile = client.get().uri("/api/v1/users/me")
                .headers(headers -> BrowserRequests.console(client, headers, state.email(), state.password()))
                .exchange().returnResult(String.class);
        scenario().profileReadStatus = profile.getStatus().value();
        scenario().profileBody = profile.getResponseBody();
        updateProfilePart0();
    }
    private void updateProfilePart0() {

        scenario().languageUpdateStatus = client.patch().uri("/api/v1/users/me")
                .headers(headers -> BrowserRequests.console(client, headers, state.email(), state.password()))
                .contentType(MediaType.APPLICATION_JSON)
                .body(Map.of("preferredLanguage", "hi"))
                .exchange().returnResult(String.class).getStatus().value();
        scenario().invalidLanguageStatus = client.patch().uri("/api/v1/users/me")
                .headers(headers -> BrowserRequests.console(client, headers, state.email(), state.password()))
                .contentType(MediaType.APPLICATION_JSON)
                .body(Map.of("preferredLanguage", "fr"))
                .exchange().returnResult(String.class).getStatus().value();


    }


    @Then("profile and authentication-method responses enforce identity ownership and validation")
    public void profileResponsesAreScoped() {
        assertThat(scenario().anonymousProfileStatus).isEqualTo(401);
        assertThat(scenario().profileReadStatus).isEqualTo(200);
        assertThat(scenario().profileBody).contains(state.email(), "BDD Console User");
        assertThat(scenario().languageUpdateStatus).isEqualTo(200);
        assertThat(scenario().invalidLanguageStatus).isEqualTo(400);
        assertThat(scenario().methodsStatus).isEqualTo(200);
        assertThat(scenario().methodsBody).contains("PASSWORD");
        assertThat(scenario().foreignMethodsStatus).isEqualTo(403);
    }

    @When("the console user changes their password over HTTP")
    public void changePasswordOverHttp() {
        scenario().passwordChangeStatus = client.put()
                .uri("/api/v1/application-accounts/{accountId}/password", state.account().getId())
                .headers(headers -> BrowserRequests.console(client, headers, state.email(), state.password()))
                .contentType(MediaType.APPLICATION_JSON)
                .body(Map.of("currentPassword", state.password(), "newPassword", UPDATED_PASSWORD))
                .exchange().returnResult(String.class).getStatus().value();

        scenario().incorrectPasswordStatus = client.put()
                .uri("/api/v1/application-accounts/{accountId}/password", state.account().getId())
                .headers(headers -> BrowserRequests.console(client, headers, state.email(), UPDATED_PASSWORD))
                .contentType(MediaType.APPLICATION_JSON)
                .body(Map.of("currentPassword", "incorrect-current-password", "newPassword", state.password()))
                .exchange().returnResult(String.class).getStatus().value();

        scenario().updatedPasswordProfileStatus = client.get().uri("/api/v1/users/me")
                .headers(headers -> BrowserRequests.console(client, headers, state.email(), UPDATED_PASSWORD))
                .exchange().returnResult(String.class).getStatus().value();
    }

    @Then("the new password authenticates and an incorrect current password is rejected")
    public void newPasswordWorks() {
        assertThat(scenario().passwordChangeStatus).isEqualTo(204);
        assertThat(scenario().incorrectPasswordStatus).isEqualTo(401);
        assertThat(scenario().updatedPasswordProfileStatus).isEqualTo(200);
    }

    @When("the user logs in and revokes the application session over HTTP")
    public void loginAndRevokeSessionOverHttp() {
        var login = client.post().uri("/api/v1/authentication-sessions").headers(h -> BrowserRequests.csrf(client, h))
                .contentType(MediaType.APPLICATION_JSON)
                .body(Map.of("email", state.email(), "applicationCode", state.applicationCode(),
                        "password", state.password()))
                .exchange().returnResult(String.class);
        scenario().sessionLoginStatus = login.getStatus().value();
        scenario().sessionCookie = login.getResponseHeaders().getFirst("Set-Cookie");
        loginAndRevokeSessionOverHttpPart1();
    }
    @When("the user logs in through the HTTPS proxy")
    public void loginThroughProxy() {
        var login = client.post().uri("/api/v1/authentication-sessions")
                .headers(h -> {
                    BrowserRequests.csrf(client, h);
                    h.set("X-Forwarded-Proto", "https");
                    h.set("X-Forwarded-Host", "dev-auth.savannah.com");
                })
                .contentType(MediaType.APPLICATION_JSON)
                .body(Map.of("email", state.email(), "applicationCode", state.applicationCode(),
                        "password", state.password()))
                .exchange().returnResult(String.class);
        assertThat(login.getStatus().value()).isEqualTo(200);
        assertThat(login.getResponseHeaders().getFirst("Set-Cookie"))
                .contains("APPCTX_" + state.applicationCode(), "Secure", "HttpOnly", "SameSite=Lax");
    }
    private void loginAndRevokeSessionOverHttpPart1() {

        String cookiePair = scenario().sessionCookie == null ? "" : scenario().sessionCookie.split(";", 2)[0];
        var revoke = client.delete().uri("/api/v1/authentication-sessions?applicationCode={code}",
                        state.applicationCode())
                .header("Cookie", cookiePair).headers(h -> BrowserRequests.csrf(client, h))
                .exchange().returnResult(String.class);
        scenario().sessionRevokeStatus = revoke.getStatus().value();
        scenario().clearedSessionCookie = revoke.getResponseHeaders().getFirst("Set-Cookie");

        scenario().missingSessionRevokeStatus = client.delete()
                .uri("/api/v1/authentication-sessions?applicationCode={code}", state.applicationCode()).headers(h -> BrowserRequests.csrf(client, h))
                .exchange().returnResult(String.class).getStatus().value();

    }


    @Then("the application session cookie is issued and cleared on revoke")
    public void sessionCookieIsIssuedAndCleared() {
        assertThat(scenario().sessionLoginStatus).isEqualTo(200);
        assertThat(scenario().sessionCookie).contains("APPCTX_" + state.applicationCode(), "HttpOnly", "Path=/bdd", "SameSite=Lax");
        assertThat(scenario().sessionCookie).doesNotContain("X-Application-Context");
        assertThat(scenario().sessionRevokeStatus).isEqualTo(200);
        assertThat(scenario().clearedSessionCookie).contains("APPCTX_" + state.applicationCode(), "Max-Age=0");
        assertThat(scenario().missingSessionRevokeStatus).isEqualTo(200);
    }
    private final com.savannah.identity.bdd.support.ScenarioContext context;

    private State scenario() { return context.state(State.class, State::new); }

    static class State {
        int anonymousProfileStatus;
        int profileReadStatus;
        int languageUpdateStatus;
        int invalidLanguageStatus;
        int methodsStatus;
        int foreignMethodsStatus;
        int passwordChangeStatus;
        int incorrectPasswordStatus;
        int updatedPasswordProfileStatus;
        String profileBody;
        String methodsBody;
        String sessionCookie;
        String clearedSessionCookie;
        int sessionLoginStatus;
        int sessionRevokeStatus;
        int missingSessionRevokeStatus;
    }
}
