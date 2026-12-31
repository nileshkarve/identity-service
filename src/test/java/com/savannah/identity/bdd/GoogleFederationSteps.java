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
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;

public class GoogleFederationSteps {
    public GoogleFederationSteps(com.savannah.identity.bdd.support.GoogleFederationStepsDependencies.Group0 group0, com.savannah.identity.bdd.support.GoogleFederationStepsDependencies.Group1 group1) {
        this.context = group0.context();
        this.applications = group0.applications();
        this.users = group0.users();
        this.accounts = group0.accounts();
        this.methods = group0.methods();
        this.externalIdentities = group0.externalIdentities();
        this.google = group0.google();
        this.links = group1.links();
        this.mail = group1.mail();
        this.fixtures = group1.fixtures();
    }

    private final ApplicationRepository applications;
    private final IdentityUserRepository users;
    private final ApplicationAccountRepository accounts;
    private final ApplicationAccountAuthMethodRepository methods;
    private final ExternalIdentityRepository externalIdentities;
    private final GoogleOidcRegistrationService google;
    private final AccountLinkService links;
    private final RecordingJavaMailSender mail;
    private final BddFixtures fixtures;















    @Given("a Savannah application with Google sign-in enabled")
    public void enabledSavannah() { setUpApplication(true);
    }

    @Given("a Personal application with Google sign-in disabled")
    public void disabledPersonal() { setUpApplication(false);
    }

    @When("a verified Google identity registers for that application")
    public void registerGoogle() {
        scenario().email="google-"+UUID.randomUUID()+"@identity.test";
        scenario().issuer="http://localhost:9561";
        scenario().subject="google-subject-"+UUID.randomUUID();
        mail.clear();
        google.register(scenario().clientId,scenario().issuer,scenario().subject,scenario().email,"Google User",true);
    }

    @Then("the account is active with Google enabled and no activation email")
    public void googleIsActiveWithoutEmail() {
        IdentityUser user=users.findByEmail(scenario().email).orElseThrow();
        ApplicationAccount account=accounts.findByIdentityUserIdAndApplicationId(user.getId(),scenario().application.getId()).orElseThrow();
        assertThat(user.getEmailVerifiedAt()).isNotNull();
        assertThat(account.getStatus()).isEqualTo(ApplicationAccountStatus.ACTIVE);
        assertThat(methods.findByApplicationAccountIdAndMethodType(account.getId(),"GOOGLE_OIDC").orElseThrow().getStatus())
                .isEqualTo(EntityStatus.ACTIVE);
        assertThat(externalIdentities.findByIssuerAndSubject(scenario().issuer,scenario().subject)).isPresent();
        assertThat(mail.activationEmailSent()).isFalse();
    }

    @When("the Google identity attempts registration")
    public void registrationAttempt() {
        scenario().email="google-"+UUID.randomUUID()+"@identity.test";
        scenario().issuer="http://localhost:9561";
        scenario().subject="google-subject-"+UUID.randomUUID();
        scenario().rejected=false;
        try { google.register(scenario().clientId,scenario().issuer,scenario().subject,scenario().email,"Google User",true);
        }
        catch (OAuth2AuthenticationException expected) {
            scenario().rejected=true;
        }
        catch (GoogleProvisioningException ex) {
            assertThat(ex.error()).isIn(GoogleRedirectError.ACCOUNT_UNAVAILABLE, GoogleRedirectError.ACCOUNT_LINK_REQUIRED);
            scenario().rejected=true;
        }
    }

    @Then("the Personal account is not created and Google remains disabled")
    public void personalGoogleBlocked() {
        assertThat(scenario().rejected).isTrue();
        assertThat(users.findByEmail(scenario().email)).isEmpty();
        assertThat(scenario().application.isGoogleOidcEnabled()).isFalse();
    }

    @Given("an existing password identity has not linked a Google subject")
    public void existingUnlinkedIdentity() {
        setUpApplication(true);
        scenario().issuer="http://localhost:9561";
        scenario().email="existing-"+UUID.randomUUID()+"@identity.test";
        scenario().owner=users.saveAndFlush(new IdentityUser(scenario().email,"Existing User",null));
        scenario().subject="google-subject-"+UUID.randomUUID();
    }

    @When("Google registration uses only the matching email")
    public void matchingEmailOnly() {
        scenario().rejected=false;
        try { google.register(scenario().clientId,scenario().issuer,scenario().subject,scenario().email,"Existing User",true);
        }
        catch (OAuth2AuthenticationException expected) { scenario().rejected=true;
        }
        catch (GoogleProvisioningException ex) {
            assertThat(ex.error()).isIn(GoogleRedirectError.ACCOUNT_UNAVAILABLE, GoogleRedirectError.ACCOUNT_LINK_REQUIRED);
            scenario().rejected=true;
        }
    }

    @Then("the external identity is not linked by email matching")
    public void emailMatchCannotLink() {
        assertThat(scenario().rejected).isTrue();
        assertThat(externalIdentities.findByIssuerAndSubject(scenario().issuer,scenario().subject)).isEmpty();
        assertThat(users.findByEmail(scenario().email).orElseThrow().getId()).isEqualTo(scenario().owner.getId());
    }

    @Given("an active application account requests an account-link challenge")
    public void accountLinkChallenge() {
        setUpApplication(true);
        scenario().email="link-"+UUID.randomUUID()+"@identity.test";
        scenario().owner=users.saveAndFlush(new IdentityUser(scenario().email,"Link User",null));
        scenario().account=accounts.saveAndFlush(new ApplicationAccount(scenario().owner.getId(),scenario().application.getId(),ApplicationAccountStatus.ACTIVE, Instant.now()));
        mail.clear();
        links.request(scenario().email,scenario().application.getCode());
        String message=mail.latestMessage().getText();
        scenario().challengeToken=fixtures.extractLinkToken(message,"accountLinkToken");
        scenario().issuer="http://localhost:9561";
        scenario().subject="link-subject-"+UUID.randomUUID();
    }

    @When("the owner completes the challenge with a verified Google identity")
    public void completeLink() { assertThat(links.complete(scenario().email,scenario().challengeToken,scenario().issuer,scenario().subject,scenario().email,true)).isTrue();
    }

    @Then("the identity is linked, can be disabled, and can be relinked after fresh proof")
    public void unlinkAndRelink() {
        var external=externalIdentities.findByIssuerAndSubject(scenario().issuer,scenario().subject).orElseThrow();
        assertThat(external.getIdentityUserId()).isEqualTo(scenario().owner.getId());
        links.unlink(scenario().email,scenario().issuer,scenario().subject);
        external=externalIdentities.findByIssuerAndSubject(scenario().issuer,scenario().subject).orElseThrow();
        assertThat(external.getStatus()).isEqualTo(EntityStatus.DISABLED);
        assertThat(external.getUnlinkedAt()).isNotNull();
        links.request(scenario().email,scenario().application.getCode());
        String message=mail.latestMessage().getText();
        String fresh=fixtures.extractLinkToken(message,"accountLinkToken");
        assertThat(links.complete(scenario().email,fresh,scenario().issuer,scenario().subject,scenario().email,true)).isTrue();
        assertThat(externalIdentities.findByIssuerAndSubject(scenario().issuer,scenario().subject).orElseThrow().getStatus())
                .isEqualTo(EntityStatus.ACTIVE);
    }

    @Given("a Google subject is already linked to another global identity")
    public void subjectOwnedByOther() {
        setUpApplication(true);
        scenario().issuer="http://localhost:9561";
        scenario().subject="owned-subject-"+UUID.randomUUID();
        scenario().email="other-owner-"+UUID.randomUUID()+"@identity.test";
        google.register(scenario().clientId,scenario().issuer,scenario().subject,scenario().email,"Owner",true);
        scenario().owner=users.findByEmail(scenario().email).orElseThrow();
        scenario().account=accounts.findByIdentityUserIdAndApplicationId(scenario().owner.getId(),scenario().application.getId()).orElseThrow();
    }

    @When("a different identity proves an account-link challenge for that subject")
    public void otherIdentityLink() {
        String otherEmail="other-"+UUID.randomUUID()+"@identity.test";
        IdentityUser other=users.saveAndFlush(new IdentityUser(otherEmail,"Other",null));
        accounts.saveAndFlush(new ApplicationAccount(other.getId(),scenario().application.getId(),ApplicationAccountStatus.ACTIVE, Instant.now()));
        links.request(otherEmail,scenario().application.getCode());
        String message=mail.latestMessage().getText();
        String token=fixtures.extractLinkToken(message,"accountLinkToken");
        assertThatThrownBy(()->links.complete(otherEmail,token,scenario().issuer,scenario().subject,otherEmail,true))
                .isInstanceOf(IllegalStateException.class);
    }

    @Then("the provider subject remains with its original identity")
    public void subjectCannotTransfer() {
        assertThat(externalIdentities.findByIssuerAndSubject(scenario().issuer,scenario().subject).orElseThrow().getIdentityUserId())
                .isEqualTo(scenario().owner.getId());
    }

    @Given("a globally disabled Google identity has accounts in two enabled applications")
    public void globallyDisabledAcrossApplications() { prepareGlobalStatusAcrossApplications(EntityStatus.DISABLED);
    }

    @Given("a globally locked Google identity has accounts in two enabled applications")
    public void globallyLockedAcrossApplications() { prepareGlobalStatusAcrossApplications(EntityStatus.LOCKED);
    }

    @When("the identity attempts Google login to either application")
    public void globalStatusBlocksApplications() {
        scenario().rejectedApplications = 0;
        for (String id : new String[] { scenario().firstClientId, scenario().secondClientId }) {
            try { google.register(id, scenario().issuer, scenario().subject, scenario().email, "Google User", true);
            }
            catch (OAuth2AuthenticationException expected) { scenario().rejectedApplications++;
            }
            catch (GoogleProvisioningException ex) {
                assertThat(ex.error()).isIn(GoogleRedirectError.ACCOUNT_UNAVAILABLE, GoogleRedirectError.ACCOUNT_LINK_REQUIRED);
                scenario().rejectedApplications++;
                scenario().rejected=true;
            }
        }
    }

    @Then("Google login is rejected for both application accounts")
    public void verifyGlobalBlock() {
        assertThat(scenario().rejectedApplications).isEqualTo(2);
        assertThat(users.findByEmail(scenario().email).orElseThrow().getStatus())
                .isIn(EntityStatus.DISABLED, EntityStatus.LOCKED);
        assertThat(accounts.findByIdentityUserIdAndApplicationId(scenario().owner.getId(), scenario().firstApplicationId)
                .orElseThrow().getStatus()).isEqualTo(ApplicationAccountStatus.ACTIVE);
        assertThat(accounts.findByIdentityUserIdAndApplicationId(scenario().owner.getId(), scenario().application.getId())
                .orElseThrow().getStatus()).isEqualTo(ApplicationAccountStatus.ACTIVE);
    }

    @Given("one Google application account is disabled while another remains enabled")
    public void applicationDisableIsScoped() {
        setUpApplication(true);
        scenario().email = "app-disable-" + UUID.randomUUID() + "@identity.test";
        scenario().issuer = "http://localhost:9561";
        scenario().subject = "app-disable-subject-" + UUID.randomUUID();
        scenario().firstApplicationId = scenario().application.getId();
        scenario().firstClientId = scenario().clientId;
        google.register(scenario().firstClientId, scenario().issuer, scenario().subject, scenario().email, "Google User", true);
        scenario().owner = users.findByEmail(scenario().email).orElseThrow();
        ApplicationAccount first = accounts.findByIdentityUserIdAndApplicationId(scenario().owner.getId(), scenario().firstApplicationId).orElseThrow();
        first.changeStatus(ApplicationAccountStatus.DISABLED);
        accounts.saveAndFlush(first);

        setUpApplication(true);
        scenario().secondClientId = scenario().clientId;
        google.register(scenario().secondClientId, scenario().issuer, scenario().subject, scenario().email, "Google User", true);
    }

    @When("the identity retries Google login in each application")
    public void appScopedRetry() {
        boolean firstRejected = false;
        try { google.register(scenario().firstClientId, scenario().issuer, scenario().subject, scenario().email, "Google User", true);
        }
        catch (IllegalStateException expected) { firstRejected = true;
        }
        catch (GoogleProvisioningException ex) {
            assertThat(ex.error()).isEqualTo(GoogleRedirectError.ACCOUNT_UNAVAILABLE);
            firstRejected=true;
        }
        assertThat(firstRejected).isTrue();
        google.register(scenario().secondClientId, scenario().issuer, scenario().subject, scenario().email, "Google User", true);
    }

    @Then("only the disabled application account is blocked")
    public void onlyOneAppBlocked() {
        assertThat(accounts.findByIdentityUserIdAndApplicationId(scenario().owner.getId(), scenario().firstApplicationId)
                .orElseThrow().getStatus()).isEqualTo(ApplicationAccountStatus.DISABLED);
        assertThat(accounts.findByIdentityUserIdAndApplicationId(scenario().owner.getId(), scenario().application.getId())
                .orElseThrow().getStatus()).isEqualTo(ApplicationAccountStatus.ACTIVE);
        assertThat(scenario().owner.getStatus()).isEqualTo(EntityStatus.ACTIVE);
    }

    private void prepareGlobalStatusAcrossApplications(EntityStatus status) {
        setUpApplication(true);
        scenario().firstApplicationId = scenario().application.getId();
        scenario().firstClientId = scenario().clientId;
        scenario().email = "global-status-" + UUID.randomUUID() + "@identity.test";
        scenario().issuer = "http://localhost:9561";
        scenario().subject = "global-status-subject-" + UUID.randomUUID();
        google.register(scenario().firstClientId, scenario().issuer, scenario().subject, scenario().email, "Google User", true);
        scenario().owner = users.findByEmail(scenario().email).orElseThrow();

        setUpApplication(true);
        scenario().secondClientId = scenario().clientId;
        google.register(scenario().secondClientId, scenario().issuer, scenario().subject, scenario().email, "Google User", true);
        scenario().owner.changeStatus(status);
        users.saveAndFlush(scenario().owner);
    }

    private void setUpApplication(boolean googleEnabled) {
        String code=fixtures.uniqueCode("APP");
        String generatedClientId="google-client-"+UUID.randomUUID();
        var applicationClient = fixtures.createApplicationWithClient(code, generatedClientId, "OIDC", "openid,email", null);
        scenario().application=applicationClient.application();
        scenario().application.setGoogleOidcEnabled(googleEnabled);
        scenario().application=applications.saveAndFlush(scenario().application);
        scenario().clientId=applicationClient.client().getClientId();
        scenario().rejected=false;
    }
    @Given("a globally {string} Google identity has accounts in two enabled applications")
    public void inactiveGlobalIdentity(String status) {
        prepareGlobalStatusAcrossApplications(EntityStatus.valueOf(status));
    }
    private final com.savannah.identity.bdd.support.ScenarioContext context;

    private State scenario() { return context.state(State.class, State::new); }

    static class State {
        ApplicationAccount account;
        String subject;
        Application application;
        String clientId;
        String email;
        String issuer;
        IdentityUser owner;
        String challengeToken;
        boolean rejected;
        UUID firstApplicationId;
        String firstClientId;
        String secondClientId;
        int rejectedApplications;
    }
}
