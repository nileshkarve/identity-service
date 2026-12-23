package com.savannah.identity.bdd;

import static org.assertj.core.api.Assertions.assertThat;

import com.savannah.identity.domain.IdentityUser;
import com.savannah.identity.repository.IdentityUserRepository;
import com.savannah.identity.service.EmailChangeService;
import com.savannah.identity.bdd.support.RecordingJavaMailSender;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;

public class AuditBoundarySteps {
    @Autowired IdentityUserRepository users;
    @Autowired EmailChangeService emailChanges;
    @Autowired RecordingJavaMailSender mail;
    @Autowired JdbcTemplate jdbc;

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
        String link = mail.latestMessageTo(nextEmail).getText().lines()
                .filter(line -> line.startsWith("http")).findFirst().orElseThrow();
        String token = URLDecoder.decode(URI.create(link).getRawQuery()
                .substring("emailChangeToken=".length()), StandardCharsets.UTF_8);
        assertThat(emailChanges.complete(email, token)).isTrue();
    }

    @Then("security events and Envers revisions remain in their separate audit stores")
    public void auditStoresAreSeparate() {
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM IDENTITY_AUDIT_EVENT WHERE EVENT_TYPE IN "
                + "('EMAIL_CHANGE_REQUESTED','EMAIL_CHANGE_COMPLETED')", Integer.class)).isGreaterThanOrEqualTo(2);
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM IDENTITY_USER_AUDIT", Integer.class))
                .isGreaterThan(revisionsBefore);
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM INFORMATION_SCHEMA.TABLES "
                + "WHERE TABLE_NAME='IDENTITY_AUDIT_EVENT_AUD'", Integer.class)).isZero();
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS "
                + "WHERE TABLE_NAME='IDENTITY_CHALLENGE_AUDIT' AND COLUMN_NAME='TOKEN_HASH'", Integer.class)).isZero();
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS "
                + "WHERE TABLE_NAME='IDEMPOTENCY_RECORD_AUDIT' AND COLUMN_NAME='REQUEST_HASH'", Integer.class)).isZero();
    }
}
