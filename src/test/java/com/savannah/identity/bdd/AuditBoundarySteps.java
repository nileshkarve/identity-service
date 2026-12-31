package com.savannah.identity.bdd;
import lombok.RequiredArgsConstructor;

import static org.assertj.core.api.Assertions.assertThat;

import com.savannah.identity.entity.IdentityUser;
import com.savannah.identity.repository.IdentityUserRepository;
import com.savannah.identity.service.EmailChangeService;
import com.savannah.identity.bdd.support.RecordingJavaMailSender;
import com.savannah.identity.bdd.support.BddFixtures;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;

@RequiredArgsConstructor
public class AuditBoundarySteps {
    private final IdentityUserRepository users;
    private final EmailChangeService emailChanges;
    private final RecordingJavaMailSender mail;
    private final JdbcTemplate jdbc;
    private final BddFixtures fixtures;





    @Given("an identity performs an audited email change")
    public void prepareAuditChange() {
        scenario().email = "audit-change-" + UUID.randomUUID() + "@identity.test";
        scenario().nextEmail = "audit-next-" + UUID.randomUUID() + "@identity.test";
        IdentityUser user = users.saveAndFlush(new IdentityUser(scenario().email, "Audit Boundary", null));
        scenario().revisionsBefore = jdbc.queryForObject("SELECT COUNT(*) FROM IDENTITY_USER_AUDIT", Integer.class);
        mail.clear();
    }

    @When("the email-change challenge is requested and redeemed")
    public void changeEmail() {
        emailChanges.request(scenario().email, scenario().nextEmail);
        String token = fixtures.extractLinkToken(mail.latestMessageTo(scenario().nextEmail).getText(), "emailChangeToken");
        assertThat(emailChanges.complete(scenario().email, token)).isTrue();
    }

    @Then("security events and Envers revisions remain in their separate audit stores")
    public void auditStoresAreSeparate() {
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM IDENTITY_AUDIT_EVENT WHERE EVENT_TYPE IN "
                + "('EMAIL_CHANGE_REQUESTED','EMAIL_CHANGE_COMPLETED')", Integer.class)).isGreaterThanOrEqualTo(2);
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM IDENTITY_USER_AUDIT", Integer.class))
                .isGreaterThan(scenario().revisionsBefore);
        for (String table : new String[] { "APP_AUTH_SESSION_AUDIT", "IDEMPOTENCY_RECORD_AUDIT",
                "APP_LOGIN_RATE_LIMIT_AUDIT", "IDENTITY_AUDIT_EVENT_AUDIT" }) {
            assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_NAME=?",
                    Integer.class, table)).as("table %s does not exist", table).isZero();
        }
        for (String[] sensitiveColumn : new String[][] {
                { "IDENTITY_CHALLENGE_AUDIT", "TOKEN_HASH" },
                { "EXTERNAL_IDENTITY_AUDIT", "ISSUER_SUBJECT_HASH" } }) {
            assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS "
                    + "WHERE TABLE_NAME=? AND COLUMN_NAME=?", Integer.class,
                    sensitiveColumn[0], sensitiveColumn[1]))
                    .as("sensitive column %s.%s is not audited", sensitiveColumn[0], sensitiveColumn[1]).isZero();
        }
    }
    private final com.savannah.identity.bdd.support.ScenarioContext context;

    private State scenario() { return context.state(State.class, State::new); }

    static class State {
        String email;
        String nextEmail;
        int revisionsBefore;
    }
}
