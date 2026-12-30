package com.savannah.identity.bdd;
import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.savannah.identity.bdd.support.RecordingJavaMailSender;
import com.savannah.identity.bdd.support.BddFixtures;
import com.savannah.identity.entity.*;
import com.savannah.identity.repository.*;
import com.savannah.identity.security.GoogleRedirectError;
import com.savannah.identity.service.AccountLinkService;
import com.savannah.identity.service.GoogleOidcRegistrationService;
import com.savannah.identity.service.GoogleProvisioningException;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;

public class GoogleFederationSteps {
    @Autowired ApplicationRepository applications;
    @Autowired IdentityUserRepository users;
    @Autowired ApplicationAccountRepository accounts;
    @Autowired ApplicationAccountAuthMethodRepository methods;
    @Autowired ExternalIdentityRepository externalIdentities;
    @Autowired GoogleOidcRegistrationService google;
    @Autowired AccountLinkService links;
    @Autowired RecordingJavaMailSender mail;
    @Autowired BddFixtures fixtures;

    private Application application;
    private String clientId;
    private String email;
    private String issuer;
    private String subject;
    private IdentityUser owner;
    private ApplicationAccount account;
    private String challengeToken;
    private boolean rejected;
    private UUID firstApplicationId;
    private String firstClientId;
    private String secondClientId;
    private int rejectedApplications;

    @Given("a Savannah application with Google sign-in enabled")
    public void enabledSavannah() { setUpApplication(true);
    }

    @Given("a Personal application with Google sign-in disabled")
    public void disabledPersonal() { setUpApplication(false);
    }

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
        IdentityUser user=users.findByEmail(email).orElseThrow();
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
        try { google.register(clientId,issuer,subject,email,"Google User",true);
        }
        catch (OAuth2AuthenticationException expected) {
            rejected=true;
        }
        catch (GoogleProvisioningException ex) {
            assertThat(ex.error()).isIn(GoogleRedirectError.ACCOUNT_UNAVAILABLE, GoogleRedirectError.ACCOUNT_LINK_REQUIRED);
            rejected=true;
        }
    }

    @Then("the Personal account is not created and Google remains disabled")
    public void personalGoogleBlocked() {
        assertThat(rejected).isTrue();
        assertThat(users.findByEmail(email)).isEmpty();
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
        try { google.register(clientId,issuer,subject,email,"Existing User",true);
        }
        catch (OAuth2AuthenticationException expected) { rejected=true;
        }
        catch (GoogleProvisioningException ex) {
            assertThat(ex.error()).isIn(GoogleRedirectError.ACCOUNT_UNAVAILABLE, GoogleRedirectError.ACCOUNT_LINK_REQUIRED);
            rejected=true;
        }
    }

    @Then("the external identity is not linked by email matching")
    public void emailMatchCannotLink() {
        assertThat(rejected).isTrue();
        assertThat(externalIdentities.findByIssuerAndSubject(issuer,subject)).isEmpty();
        assertThat(users.findByEmail(email).orElseThrow().getId()).isEqualTo(owner.getId());
    }

    @Given("an active application account requests an account-link challenge")
    public void accountLinkChallenge() {
        setUpApplication(true);
        email="link-"+UUID.randomUUID()+"@identity.test";
        owner=users.saveAndFlush(new IdentityUser(email,"Link User",null));
        account=accounts.saveAndFlush(new ApplicationAccount(owner.getId(),application.getId(),ApplicationAccountStatus.ACTIVE, Instant.now()));
        mail.clear();
        links.request(email,application.getCode());
        String message=mail.latestMessage().getText();
        challengeToken=fixtures.extractLinkToken(message,"accountLinkToken");
        issuer="http://localhost:9561";
        subject="link-subject-"+UUID.randomUUID();
    }

    @When("the owner completes the challenge with a verified Google identity")
    public void completeLink() { assertThat(links.complete(email,challengeToken,issuer,subject,email,true)).isTrue();
    }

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
        String fresh=fixtures.extractLinkToken(message,"accountLinkToken");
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
        owner=users.findByEmail(email).orElseThrow();
        account=accounts.findByIdentityUserIdAndApplicationId(owner.getId(),application.getId()).orElseThrow();
    }

    @When("a different identity proves an account-link challenge for that subject")
    public void otherIdentityLink() {
        String otherEmail="other-"+UUID.randomUUID()+"@identity.test";
        IdentityUser other=users.saveAndFlush(new IdentityUser(otherEmail,"Other",null));
        accounts.saveAndFlush(new ApplicationAccount(other.getId(),application.getId(),ApplicationAccountStatus.ACTIVE, Instant.now()));
        links.request(otherEmail,application.getCode());
        String message=mail.latestMessage().getText();
        String token=fixtures.extractLinkToken(message,"accountLinkToken");
        assertThatThrownBy(()->links.complete(otherEmail,token,issuer,subject,otherEmail,true))
                .isInstanceOf(IllegalStateException.class);
    }

    @Then("the provider subject remains with its original identity")
    public void subjectCannotTransfer() {
        assertThat(externalIdentities.findByIssuerAndSubject(issuer,subject).orElseThrow().getIdentityUserId())
                .isEqualTo(owner.getId());
    }

    @Given("a globally disabled Google identity has accounts in two enabled applications")
    public void globallyDisabledAcrossApplications() { prepareGlobalStatusAcrossApplications(EntityStatus.DISABLED);
    }

    @Given("a globally locked Google identity has accounts in two enabled applications")
    public void globallyLockedAcrossApplications() { prepareGlobalStatusAcrossApplications(EntityStatus.LOCKED);
    }

    @When("the identity attempts Google login to either application")
    public void globalStatusBlocksApplications() {
        rejectedApplications = 0;
        for (String id : new String[] { firstClientId, secondClientId }) {
            try { google.register(id, issuer, subject, email, "Google User", true);
            }
            catch (OAuth2AuthenticationException expected) { rejectedApplications++;
            }
            catch (GoogleProvisioningException ex) {
                assertThat(ex.error()).isIn(GoogleRedirectError.ACCOUNT_UNAVAILABLE, GoogleRedirectError.ACCOUNT_LINK_REQUIRED);
                rejectedApplications++;
                rejected=true;
            }
        }
    }

    @Then("Google login is rejected for both application accounts")
    public void verifyGlobalBlock() {
        assertThat(rejectedApplications).isEqualTo(2);
        assertThat(users.findByEmail(email).orElseThrow().getStatus())
                .isIn(EntityStatus.DISABLED, EntityStatus.LOCKED);
        assertThat(accounts.findByIdentityUserIdAndApplicationId(owner.getId(), firstApplicationId)
                .orElseThrow().getStatus()).isEqualTo(ApplicationAccountStatus.ACTIVE);
        assertThat(accounts.findByIdentityUserIdAndApplicationId(owner.getId(), application.getId())
                .orElseThrow().getStatus()).isEqualTo(ApplicationAccountStatus.ACTIVE);
    }

    @Given("one Google application account is disabled while another remains enabled")
    public void applicationDisableIsScoped() {
        setUpApplication(true);
        email = "app-disable-" + UUID.randomUUID() + "@identity.test";
        issuer = "http://localhost:9561";
        subject = "app-disable-subject-" + UUID.randomUUID();
        firstApplicationId = application.getId();
        firstClientId = clientId;
        google.register(firstClientId, issuer, subject, email, "Google User", true);
        owner = users.findByEmail(email).orElseThrow();
        ApplicationAccount first = accounts.findByIdentityUserIdAndApplicationId(owner.getId(), firstApplicationId).orElseThrow();
        first.changeStatus(ApplicationAccountStatus.DISABLED);
        accounts.saveAndFlush(first);

        setUpApplication(true);
        secondClientId = clientId;
        google.register(secondClientId, issuer, subject, email, "Google User", true);
    }

    @When("the identity retries Google login in each application")
    public void appScopedRetry() {
        boolean firstRejected = false;
        try { google.register(firstClientId, issuer, subject, email, "Google User", true);
        }
        catch (IllegalStateException expected) { firstRejected = true;
        }
        catch (GoogleProvisioningException ex) {
            assertThat(ex.error()).isEqualTo(GoogleRedirectError.ACCOUNT_UNAVAILABLE);
            firstRejected=true;
        }
        assertThat(firstRejected).isTrue();
        google.register(secondClientId, issuer, subject, email, "Google User", true);
    }

    @Then("only the disabled application account is blocked")
    public void onlyOneAppBlocked() {
        assertThat(accounts.findByIdentityUserIdAndApplicationId(owner.getId(), firstApplicationId)
                .orElseThrow().getStatus()).isEqualTo(ApplicationAccountStatus.DISABLED);
        assertThat(accounts.findByIdentityUserIdAndApplicationId(owner.getId(), application.getId())
                .orElseThrow().getStatus()).isEqualTo(ApplicationAccountStatus.ACTIVE);
        assertThat(owner.getStatus()).isEqualTo(EntityStatus.ACTIVE);
    }

    private void prepareGlobalStatusAcrossApplications(EntityStatus status) {
        setUpApplication(true);
        firstApplicationId = application.getId();
        firstClientId = clientId;
        email = "global-status-" + UUID.randomUUID() + "@identity.test";
        issuer = "http://localhost:9561";
        subject = "global-status-subject-" + UUID.randomUUID();
        google.register(firstClientId, issuer, subject, email, "Google User", true);
        owner = users.findByEmail(email).orElseThrow();

        setUpApplication(true);
        secondClientId = clientId;
        google.register(secondClientId, issuer, subject, email, "Google User", true);
        owner.changeStatus(status);
        users.saveAndFlush(owner);
    }

    private void setUpApplication(boolean googleEnabled) {
        String code=fixtures.uniqueCode("APP");
        String generatedClientId="google-client-"+UUID.randomUUID();
        var applicationClient = fixtures.createApplicationWithClient(code, generatedClientId, "OIDC", "openid,email", null);
        application=applicationClient.application();
        application.setGoogleOidcEnabled(googleEnabled);
        application=applications.saveAndFlush(application);
        clientId=applicationClient.client().getClientId();
        rejected=false;
    }
}
