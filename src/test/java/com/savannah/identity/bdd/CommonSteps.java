package com.savannah.identity.bdd;

import com.savannah.identity.bdd.support.BddFixtures;
import com.savannah.identity.bdd.support.ScenarioContext;
import io.cucumber.java.en.Given;
import lombok.RequiredArgsConstructor;
import com.savannah.identity.config.IdentityProperties;
import com.savannah.identity.bdd.support.RecordingJavaMailSender;
import com.savannah.identity.repository.IdentityUserRepository;
import com.savannah.identity.repository.ApplicationAccountRepository;
import org.springframework.test.web.servlet.client.RestTestClient;
import org.springframework.http.MediaType;
import java.util.Map;
import java.util.regex.Pattern;

@RequiredArgsConstructor
public class CommonSteps {
    private final BddFixtures fixtures;
    private final ScenarioContext state;
    private final IdentityProperties properties;
    private final IdentityUserRepository users;
    private final ApplicationAccountRepository accounts;
    private final RecordingJavaMailSender mail;
    private final RestTestClient client;

    @Given("an active password account is ready for application {string}")
    public void activePasswordAccountReady(String prefix) {
        state.setPasswordAccount(fixtures.createActivePasswordAccount(fixtures.uniqueCode(prefix),
                fixtures.uniqueEmail(prefix), "Fixture-Password-2026!"));
    }

    @Given("an active console password account is ready")
    public void activeConsolePasswordAccountReady() {
        state.setPasswordAccount(fixtures.createActiveConsolePasswordAccount("console-http"));
    }
    @Given("an activated console administrator exists")
    public void activatedAdministratorExists() {
        String email = properties.bootstrap().adminEmail();
        var user = users.findByEmail(email).orElseThrow();
        boolean active = accounts.findAll().stream()
                .anyMatch(account -> account.getIdentityUserId().equals(user.getId())
                        && account.getStatus() == com.savannah.identity.entity.ApplicationAccountStatus.ACTIVE);
        if (active) return;
        var body = mail.latestMessageTo(email).getText();
        var matcher = Pattern.compile("[?&]token=([^\\s&]+)").matcher(body);
        if (!matcher.find()) throw new IllegalStateException("Activation link missing");
        String token = java.net.URLDecoder.decode(matcher.group(1), java.nio.charset.StandardCharsets.UTF_8);
        client.post().uri("/api/v1/public/activations").headers(h -> BrowserRequests.csrf(client, h)).contentType(MediaType.APPLICATION_JSON)
                .body(Map.of("token", token, "newPassword", "Initial-Console-Password-2026!"))
                .exchange().expectStatus().isOk();
    }
}

