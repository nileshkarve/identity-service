package com.savannah.identity.bdd;

import com.savannah.identity.bdd.support.BddFixtures;
import com.savannah.identity.bdd.support.RecordingJavaMailSender;
import com.savannah.identity.bdd.support.ScenarioContext;
import com.savannah.identity.entity.ApplicationAccount;
import com.savannah.identity.repository.ApplicationAccountRepository;
import com.savannah.identity.service.ApplicationPasswordService;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.AuthenticationException;
import java.util.UUID;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@RequiredArgsConstructor
public class PasswordCredentialSteps {
    private final BddFixtures fixtures;
    private final ApplicationPasswordService passwords;
    private final ApplicationAccountRepository accounts;
    private final RecordingJavaMailSender mail;
    private final ScenarioContext context;

    private State scenario() { return context.state(State.class, State::new); }

    @Given("an active application account with no failed password attempts")
    public void activeAccount() {
        var state = scenario();
        state.password = UUID.randomUUID().toString();
        state.fixture = fixtures.createActivePasswordAccount(fixtures.uniqueCode("LOCK"),
                fixtures.uniqueEmail("lock"), state.password);
    }

    @When("five consecutive password failures occur")
    public void recordFailures() {
        for (int attempt = 0; attempt < 5; attempt++) {
            assertThatThrownBy(() -> passwords.authenticate(scenario().fixture.user().getEmail(),
                    scenario().fixture.application().getCode(), "incorrect", "127.0.0.1"))
                    .isInstanceOf(AuthenticationException.class);
        }
    }

    private ApplicationAccount account() {
        return accounts.findById(scenario().fixture.account().getId()).orElseThrow();
    }

    @Then("the account is temporarily locked")
    public void assertLocked() {
        assertThat(account().isTemporarilyLocked(java.time.Instant.now())).isTrue();
        assertThat(account().getFailedLoginAttempts()).isEqualTo(5);
    }

    @When("the account is successfully authenticated")
    public void successfulAuthentication() {
        String email = scenario().fixture.user().getEmail();
        passwords.requestReset(email, scenario().fixture.application().getCode());
        String token = fixtures.extractLinkToken(mail.latestMessageTo(email).getText(), "token");
        assertThat(passwords.completeReset(token, scenario().password)).isTrue();
        passwords.authenticate(email, scenario().fixture.application().getCode(), scenario().password, "127.0.0.1");
    }

    @Then("the temporary lock is cleared")
    public void assertUnlocked() {
        assertThat(account().getFailedLoginAttempts()).isZero();
    }

    static class State {
        BddFixtures.PasswordAccount fixture;
        String password;
    }
}
