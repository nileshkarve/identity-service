package com.savannah.identity.bdd;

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
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;

public class AuditBoundarySteps {
    @Autowired IdentityUserRepository users;
    @Autowired EmailChangeService emailChanges;
    @Autowired RecordingJavaMailSender mail;
    @Autowired JdbcTemplate jdbc;
    @Autowired BddFixtures fixtures;

    private String email;
    private String nextEmail;
    private int revisionsBefore;

    @Given("an identity performs an audited email change")
    public void prepareAuditChange() {
        email = "audit-change-" + UUID.randomUUID() + "@identity.test";
        nextEmail = "audit-next-" + UUID.randomUUID() + "@identity.test";
        IdentityUser user = users.saveAndFlush(new IdentityUser(email, "Audit Boundary", null));
        revisionsBefore = jdbc.queryForObject("SELECT COUNT(*) FROM IDENTITY_USER_AUDIT", Integer.class);
        mail.clear();
    }

    @When("the email-change challenge is requested and redeemed")
    public void changeEmail() {
        emailChanges.request(email, nextEmail);
        String token = fixtures.extractLinkToken(mail.latestMessageTo(nextEmail).getText(), "emailChangeToken");
        assertThat(emailChanges.complete(email, token)).isTrue();
    }

    @Then("security events and Envers revisions remain in their separate audit stores")
    public void auditStoresAreSeparate() {
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM IDENTITY_AUDIT_EVENT WHERE EVENT_TYPE IN "
                + "('EMAIL_CHANGE_REQUESTED','EMAIL_CHANGE_COMPLETED')", Integer.class)).isGreaterThanOrEqualTo(2);
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM IDENTITY_USER_AUDIT", Integer.class))
                .isGreaterThan(revisionsBefore);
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
}
