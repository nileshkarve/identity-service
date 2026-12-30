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
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.crypto.password.PasswordEncoder;

public class PasswordResetChallengeSteps {
    @Autowired ApplicationRepository applications;
    @Autowired IdentityUserRepository users;
    @Autowired ApplicationAccountRepository accounts;
    @Autowired ApplicationAccountAuthMethodRepository authMethods;
    @Autowired ApplicationPasswordCredentialRepository credentials;
    @Autowired IdentityChallengeRepository challenges;
    @Autowired ApplicationPasswordService passwords;
    @Autowired ChallengeTokenService tokens;
    @Autowired PasswordEncoder encoder;
    @Autowired RecordingJavaMailSender mail;

    private IdentityUser user;
    private Application first;
    private Application second;
    private ApplicationAccount firstAccount;
    private String rawToken;
    private boolean resetResult;

    @Given("the same global user has password accounts in Savannah and Personal")
    public void twoAccounts() {
        String suffix=UUID.randomUUID().toString().replace("-","").substring(0,10).toUpperCase();
        first=applications.saveAndFlush(new Application("SAV_"+suffix,"Savannah", "https://sav-"+suffix.toLowerCase(java.util.Locale.ROOT)+".savannah.test/login", "https://sav-"+suffix.toLowerCase(java.util.Locale.ROOT)+".savannah.test/activate", "https://sav-"+suffix.toLowerCase(java.util.Locale.ROOT)+".savannah.test/reset-password"));
        second=applications.saveAndFlush(new Application("PER_"+suffix,"Personal", "https://per-"+suffix.toLowerCase(java.util.Locale.ROOT)+".savannah.test/login", "https://per-"+suffix.toLowerCase(java.util.Locale.ROOT)+".savannah.test/activate", "https://per-"+suffix.toLowerCase(java.util.Locale.ROOT)+".savannah.test/reset-password"));
        user=users.saveAndFlush(new IdentityUser("reset-"+suffix.toLowerCase()+"@identity.test","Reset User",null));
        firstAccount=accounts.saveAndFlush(new ApplicationAccount(user.getId(),first.getId(),ApplicationAccountStatus.ACTIVE, Instant.now()));
        ApplicationAccount secondAccount=accounts.saveAndFlush(new ApplicationAccount(user.getId(),second.getId(),ApplicationAccountStatus.ACTIVE, Instant.now()));
        authMethods.saveAndFlush(new ApplicationAccountAuthMethod(firstAccount.getId(),"PASSWORD",EntityStatus.ACTIVE));
        authMethods.saveAndFlush(new ApplicationAccountAuthMethod(secondAccount.getId(),"PASSWORD",EntityStatus.ACTIVE));
        credentials.saveAndFlush(new ApplicationPasswordCredential(firstAccount.getId(),encoder.encode("Savannah-Old-Password-1"),Instant.now()));
        credentials.saveAndFlush(new ApplicationPasswordCredential(secondAccount.getId(),encoder.encode("Personal-Old-Password-2"),Instant.now()));
        mail.clear();
    }

    @When("a password reset is completed for Savannah")
    public void resetSavannah() {
        passwords.requestReset(user.getEmail(),first.getCode());
        String message=mail.latestMessage().getText();
        var match=java.util.regex.Pattern.compile("https?://\\S+token=[A-Za-z0-9_-]+").matcher(message);
        if(!match.find()) throw new IllegalStateException("Password reset URL was not included in the email");
        String url=match.group();
        rawToken=URLDecoder.decode(URI.create(url).getRawQuery().substring("token=".length()),StandardCharsets.UTF_8);
        resetResult=passwords.completeReset(rawToken,"Savannah-New-Password-3");
    }

    @Then("only the Savannah credential changes and the reset challenge is single use")
    public void assertScopedReset() {
        assertThat(resetResult).isTrue();
        assertThat(passwords.authenticate(user.getEmail(),first.getCode(),"Savannah-New-Password-3","192.0.2.30")).isNotNull();
        assertThat(passwords.authenticate(user.getEmail(),second.getCode(),"Personal-Old-Password-2","192.0.2.31")).isNotNull();
        assertThat(passwords.completeReset(rawToken,"Savannah-Replayed-Password-4")).isFalse();
    }

    @Given("an active password reset challenge with a past expiry")
    public void expiredChallenge() {
        twoAccounts();
        rawToken=tokens.createToken();
        challenges.saveAndFlush(new IdentityChallenge(user.getId(),firstAccount.getId(),ChallengePurpose.PASSWORD_RESET,
                user.getEmail(),tokens.hash(rawToken),Instant.now().minusSeconds(1)));
    }

    @When("the expired reset challenge is redeemed")
    public void redeemExpired() { resetResult=passwords.completeReset(rawToken,"A-Valid-Password-765");
    }

    @Then("the expired challenge is rejected and marked expired")
    public void assertExpired() {
        assertThat(resetResult).isFalse();
        assertThat(challenges.findByTokenHash(tokens.hash(rawToken)).orElseThrow().getStatus()).isEqualTo(ChallengeStatus.EXPIRED);
    }

    @Given("an active password reset challenge awaiting password selection")
    public void activeChallenge() {
        twoAccounts();
        rawToken=tokens.createToken();
        challenges.saveAndFlush(new IdentityChallenge(user.getId(),firstAccount.getId(),ChallengePurpose.PASSWORD_RESET,
                user.getEmail(),tokens.hash(rawToken),Instant.now().plusSeconds(900)));
    }

    @When("five invalid password selections are attempted")
    public void invalidAttempts() {
        for(int i=0;i<5;i++) resetResult=passwords.completeReset(rawToken,"short");
    }

    @Then("the challenge is revoked at the attempt limit")
    public void assertAttemptLimit() {
        IdentityChallenge challenge=challenges.findByTokenHash(tokens.hash(rawToken)).orElseThrow();
        assertThat(resetResult).isFalse();
        assertThat(challenge.getAttempts()).isEqualTo(5);
        assertThat(challenge.getStatus()).isEqualTo(ChallengeStatus.REVOKED);
        assertThat(passwords.completeReset(rawToken,"A-Valid-Password-765")).isFalse();
    }
}
