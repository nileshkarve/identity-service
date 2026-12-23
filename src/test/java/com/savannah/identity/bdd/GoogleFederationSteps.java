package com.savannah.identity.bdd;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.savannah.identity.bdd.support.RecordingJavaMailSender;
import com.savannah.identity.domain.*;
import com.savannah.identity.repository.*;
import com.savannah.identity.service.AccountLinkService;
import com.savannah.identity.service.GoogleOidcRegistrationService;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;

public class GoogleFederationSteps {
    @Autowired ApplicationRepository applications;
    @Autowired ApplicationOauthClientRepository clients;
    @Autowired IdentityUserRepository users;
    @Autowired ApplicationAccountRepository accounts;
    @Autowired ApplicationAccountAuthMethodRepository methods;
    @Autowired ExternalIdentityRepository externalIdentities;
    @Autowired GoogleOidcRegistrationService google;
    @Autowired AccountLinkService links;
    @Autowired RecordingJavaMailSender mail;

    private Application application;
    private String clientId;
    private String email;
    private String issuer;
    private String subject;
    private IdentityUser owner;
    private ApplicationAccount account;
    private String challengeToken;
    private boolean rejected;

    @Given("a Savannah application with Google sign-in enabled")
    public void enabledSavannah() { setUpApplication(true); }

    @Given("a Personal application with Google sign-in disabled")
    public void disabledPersonal() { setUpApplication(false); }

    @When("a verified Google identity registers for that application")
    public void registerGoogle() {
        email="google-"+UUID.randomUUID()+"@identity.test";
        issuer="http://localhost:9561";
        subject="google-subject-"+UUID.randomUUID();
        mail.clear();
        google.register(clientId,issuer,subject,email,"Google User",true);
    }

    @Then("the account is active with Google enabled and no activation email")
    public void googleIsActiveWithoutEmail() {
        IdentityUser user=users.findByEmailIgnoreCase(email).orElseThrow();
        ApplicationAccount account=accounts.findByIdentityUserIdAndApplicationId(user.getId(),application.getId()).orElseThrow();
        assertThat(user.getEmailVerifiedAt()).isNotNull();
        assertThat(account.getStatus()).isEqualTo(ApplicationAccountStatus.ACTIVE);
        assertThat(methods.findByApplicationAccountIdAndMethodType(account.getId(),"GOOGLE_OIDC").orElseThrow().getStatus())
                .isEqualTo(EntityStatus.ACTIVE);
        assertThat(externalIdentities.findByIssuerAndSubject(issuer,subject)).isPresent();
        assertThat(mail.activationEmailSent()).isFalse();
    }

    @When("the Google identity attempts registration")
    public void registrationAttempt() {
        email="google-"+UUID.randomUUID()+"@identity.test";
        issuer="http://localhost:9561";
        subject="google-subject-"+UUID.randomUUID();
        rejected=false;
        try { google.register(clientId,issuer,subject,email,"Google User",true); }
        catch (OAuth2AuthenticationException expected) { rejected=true; }
    }

    @Then("the Personal account is not created and Google remains disabled")
    public void personalGoogleBlocked() {
        assertThat(rejected).isTrue();
        assertThat(users.findByEmailIgnoreCase(email)).isEmpty();
        assertThat(application.isGoogleOidcEnabled()).isFalse();
    }

    @Given("an existing password identity has not linked a Google subject")
    public void existingUnlinkedIdentity() {
        setUpApplication(true);
        issuer="http://localhost:9561";
        email="existing-"+UUID.randomUUID()+"@identity.test";
        owner=users.saveAndFlush(new IdentityUser(email,"Existing User",null));
        subject="google-subject-"+UUID.randomUUID();
    }

    @When("Google registration uses only the matching email")
    public void matchingEmailOnly() {
        rejected=false;
        try { google.register(clientId,issuer,subject,email,"Existing User",true); }
        catch (OAuth2AuthenticationException expected) { rejected=true; }
    }

    @Then("the external identity is not linked by email matching")
    public void emailMatchCannotLink() {
        assertThat(rejected).isTrue();
        assertThat(externalIdentities.findByIssuerAndSubject(issuer,subject)).isEmpty();
        assertThat(users.findByEmailIgnoreCase(email).orElseThrow().getId()).isEqualTo(owner.getId());
    }

    @Given("an active application account requests an account-link challenge")
    public void accountLinkChallenge() {
        setUpApplication(true);
        email="link-"+UUID.randomUUID()+"@identity.test";
        owner=users.saveAndFlush(new IdentityUser(email,"Link User",null));
        account=accounts.saveAndFlush(new ApplicationAccount(owner.getId(),application.getId(),ApplicationAccountStatus.ACTIVE));
        mail.clear();
        links.request(email,application.getCode());
        String message=mail.latestMessage().getText();
        String url=message.lines().filter(line->line.startsWith("http")).findFirst().orElseThrow();
        challengeToken=URLDecoder.decode(URI.create(url).getRawQuery().substring("accountLinkToken=".length()),StandardCharsets.UTF_8);
        issuer="http://localhost:9561";
        subject="link-subject-"+UUID.randomUUID();
    }

    @When("the owner completes the challenge with a verified Google identity")
    public void completeLink() { assertThat(links.complete(email,challengeToken,issuer,subject,email,true)).isTrue(); }

    @Then("the identity is linked, can be disabled, and can be relinked after fresh proof")
    public void unlinkAndRelink() {
        var external=externalIdentities.findByIssuerAndSubject(issuer,subject).orElseThrow();
        assertThat(external.getIdentityUserId()).isEqualTo(owner.getId());
        links.unlink(email,issuer,subject);
        external=externalIdentities.findByIssuerAndSubject(issuer,subject).orElseThrow();
        assertThat(external.getStatus()).isEqualTo(EntityStatus.DISABLED);
        assertThat(external.getUnlinkedAt()).isNotNull();
        links.request(email,application.getCode());
        String message=mail.latestMessage().getText();
        String url=message.lines().filter(line->line.startsWith("http")).reduce((first,last)->last).orElseThrow();
        String fresh=URLDecoder.decode(URI.create(url).getRawQuery().substring("accountLinkToken=".length()),StandardCharsets.UTF_8);
        assertThat(links.complete(email,fresh,issuer,subject,email,true)).isTrue();
        assertThat(externalIdentities.findByIssuerAndSubject(issuer,subject).orElseThrow().getStatus())
                .isEqualTo(EntityStatus.ACTIVE);
    }

    @Given("a Google subject is already linked to another global identity")
    public void subjectOwnedByOther() {
        setUpApplication(true);
        issuer="http://localhost:9561";
        subject="owned-subject-"+UUID.randomUUID();
        email="other-owner-"+UUID.randomUUID()+"@identity.test";
        google.register(clientId,issuer,subject,email,"Owner",true);
        owner=users.findByEmailIgnoreCase(email).orElseThrow();
        account=accounts.findByIdentityUserIdAndApplicationId(owner.getId(),application.getId()).orElseThrow();
    }

    @When("a different identity proves an account-link challenge for that subject")
    public void otherIdentityLink() {
        String otherEmail="other-"+UUID.randomUUID()+"@identity.test";
        IdentityUser other=users.saveAndFlush(new IdentityUser(otherEmail,"Other",null));
        accounts.saveAndFlush(new ApplicationAccount(other.getId(),application.getId(),ApplicationAccountStatus.ACTIVE));
        links.request(otherEmail,application.getCode());
        String message=mail.latestMessage().getText();
        String url=message.lines().filter(line->line.startsWith("http")).findFirst().orElseThrow();
        String token=URLDecoder.decode(URI.create(url).getRawQuery().substring("accountLinkToken=".length()),StandardCharsets.UTF_8);
        assertThatThrownBy(()->links.complete(otherEmail,token,issuer,subject,otherEmail,true))
                .isInstanceOf(IllegalStateException.class);
    }

    @Then("the provider subject remains with its original identity")
    public void subjectCannotTransfer() {
        assertThat(externalIdentities.findByIssuerAndSubject(issuer,subject).orElseThrow().getIdentityUserId())
                .isEqualTo(owner.getId());
    }

    private void setUpApplication(boolean googleEnabled) {
        String code="APP_"+UUID.randomUUID().toString().replace("-","").substring(0,10).toUpperCase();
        application=new Application(code,code);
        application.setGoogleOidcEnabled(googleEnabled);
        application=applications.saveAndFlush(application);
        clientId="google-client-"+UUID.randomUUID();
        clients.saveAndFlush(new ApplicationOauthClient(application.getId(),clientId,"OIDC", "openid,email"));
        rejected=false;
    }
}
