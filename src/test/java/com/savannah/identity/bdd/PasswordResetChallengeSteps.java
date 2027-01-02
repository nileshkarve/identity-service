package com.savannah.identity.bdd;

import static org.assertj.core.api.Assertions.assertThat;

import com.savannah.identity.bdd.support.RecordingJavaMailSender;
import com.savannah.identity.entity.*;
import com.savannah.identity.repository.*;
import com.savannah.identity.service.ApplicationPasswordService;
import com.savannah.identity.service.ChallengeTokenService;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.UUID;
import org.springframework.security.crypto.password.PasswordEncoder;

public class PasswordResetChallengeSteps {
    public PasswordResetChallengeSteps(com.savannah.identity.bdd.support.PasswordResetChallengeStepsDependencies.Group0 group0, com.savannah.identity.bdd.support.PasswordResetChallengeStepsDependencies.Group1 group1) {
        this.context = group0.context();
        this.applications = group0.applications();
        this.users = group0.users();
        this.accounts = group0.accounts();
        this.authMethods = group0.authMethods();
        this.credentials = group0.credentials();
        this.challenges = group0.challenges();
        this.passwords = group1.passwords();
        this.tokens = group1.tokens();
        this.encoder = group1.encoder();
        this.mail = group1.mail();
    }

    private final ApplicationRepository applications;
    private final IdentityUserRepository users;
    private final ApplicationAccountRepository accounts;
    private final ApplicationAccountAuthMethodRepository authMethods;
    private final ApplicationPasswordCredentialRepository credentials;
    private final IdentityChallengeRepository challenges;
    private final ApplicationPasswordService passwords;
    private final ChallengeTokenService tokens;
    private final PasswordEncoder encoder;
    private final RecordingJavaMailSender mail;








    @Given("the same global user has password accounts in Savannah and Personal")
    public void twoAccounts() {
        String suffix=UUID.randomUUID().toString().replace("-","").substring(0,10).toUpperCase();
        scenario().first=applications.saveAndFlush(new Application("SAV_"+suffix,"Savannah", "https://sav-"+suffix.toLowerCase(java.util.Locale.ROOT)+".savannah.test/login", "https://sav-"+suffix.toLowerCase(java.util.Locale.ROOT)+".savannah.test/activate", "https://sav-"+suffix.toLowerCase(java.util.Locale.ROOT)+".savannah.test/reset-password"));
        scenario().second=applications.saveAndFlush(new Application("PER_"+suffix,"Personal", "https://per-"+suffix.toLowerCase(java.util.Locale.ROOT)+".savannah.test/login", "https://per-"+suffix.toLowerCase(java.util.Locale.ROOT)+".savannah.test/activate", "https://per-"+suffix.toLowerCase(java.util.Locale.ROOT)+".savannah.test/reset-password"));
        scenario().user=users.saveAndFlush(new IdentityUser("reset-"+suffix.toLowerCase()+"@identity.test","Reset User",null));
        scenario().firstAccount=accounts.saveAndFlush(new ApplicationAccount(scenario().user.getId(),scenario().first.getId(),ApplicationAccountStatus.ACTIVE, Instant.now()));
        ApplicationAccount secondAccount=accounts.saveAndFlush(new ApplicationAccount(scenario().user.getId(),scenario().second.getId(),ApplicationAccountStatus.ACTIVE, Instant.now()));
        authMethods.saveAndFlush(new ApplicationAccountAuthMethod(scenario().firstAccount.getId(),"PASSWORD",EntityStatus.ACTIVE));
        authMethods.saveAndFlush(new ApplicationAccountAuthMethod(secondAccount.getId(),"PASSWORD",EntityStatus.ACTIVE));
        credentials.saveAndFlush(new ApplicationPasswordCredential(scenario().firstAccount.getId(),encoder.encode("Savannah-Old-Password-1"),Instant.now()));
        credentials.saveAndFlush(new ApplicationPasswordCredential(secondAccount.getId(),encoder.encode("Personal-Old-Password-2"),Instant.now()));
        mail.clear();
    }

    @When("a password reset is completed for Savannah")
    public void resetSavannah() {
        passwords.requestReset(scenario().user.getEmail(),scenario().first.getCode());
        String message=mail.latestMessage().getText();
        var match=java.util.regex.Pattern.compile("https?://\\S+token=[A-Za-z0-9_-]+").matcher(message);
        if(!match.find()) throw new IllegalStateException("Password reset URL was not included in the email");
        String url=match.group();
        scenario().rawToken=URLDecoder.decode(URI.create(url).getRawQuery().substring("token=".length()),StandardCharsets.UTF_8);
        scenario().resetResult=passwords.completeReset(scenario().rawToken,"Savannah-New-Password-3");
    }

    @Then("only the Savannah credential changes and the reset challenge is single use")
    public void assertScopedReset() {
        assertThat(scenario().resetResult).isTrue();
        assertThat(passwords.authenticate(scenario().user.getEmail(),scenario().first.getCode(),"Savannah-New-Password-3","192.0.2.30")).isNotNull();
        assertThat(passwords.authenticate(scenario().user.getEmail(),scenario().second.getCode(),"Personal-Old-Password-2","192.0.2.31")).isNotNull();
        assertThat(passwords.completeReset(scenario().rawToken,"Savannah-Replayed-Password-4")).isFalse();
    }

    @Given("an active password reset challenge with a past expiry")
    public void expiredChallenge() {
        twoAccounts();
        scenario().rawToken=tokens.createToken();
        challenges.saveAndFlush(new IdentityChallenge(scenario().user.getId(),scenario().firstAccount.getId(),ChallengePurpose.PASSWORD_RESET,
                scenario().user.getEmail(),tokens.hash(scenario().rawToken),Instant.now().minusSeconds(1)));
    }

    @When("the expired reset challenge is redeemed")
    public void redeemExpired() { scenario().resetResult=passwords.completeReset(scenario().rawToken,"A-Valid-Password-765");
    }

    @Then("the expired challenge is rejected and marked expired")
    public void assertExpired() {
        assertThat(scenario().resetResult).isFalse();
        assertThat(challenges.findByTokenHash(tokens.hash(scenario().rawToken)).orElseThrow().getStatus()).isEqualTo(ChallengeStatus.EXPIRED);
    }

    @Given("an active password reset challenge awaiting password selection")
    public void activeChallenge() {
        twoAccounts();
        scenario().rawToken=tokens.createToken();
        challenges.saveAndFlush(new IdentityChallenge(scenario().user.getId(),scenario().firstAccount.getId(),ChallengePurpose.PASSWORD_RESET,
                scenario().user.getEmail(),tokens.hash(scenario().rawToken),Instant.now().plusSeconds(900)));
    }

    @When("five invalid password selections are attempted")
    public void invalidAttempts() {
        for(int i=0;i<5;i++) scenario().resetResult=passwords.completeReset(scenario().rawToken,"short");
    }

    @Then("the challenge is revoked at the attempt limit")
    public void assertAttemptLimit() {
        IdentityChallenge challenge=challenges.findByTokenHash(tokens.hash(scenario().rawToken)).orElseThrow();
        assertThat(scenario().resetResult).isFalse();
        assertThat(challenge.getAttempts()).isEqualTo(5);
        assertThat(challenge.getStatus()).isEqualTo(ChallengeStatus.REVOKED);
        assertThat(passwords.completeReset(scenario().rawToken,"A-Valid-Password-765")).isFalse();
    }
    private final com.savannah.identity.bdd.support.ScenarioContext context;

    private State scenario() { return context.state(State.class, State::new); }

    static class State {
        IdentityUser user;
        Application first;
        Application second;
        ApplicationAccount firstAccount;
        String rawToken;
        boolean resetResult;
    }
}
