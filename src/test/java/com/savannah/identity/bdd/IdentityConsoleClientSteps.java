package com.savannah.identity.bdd;

import static org.assertj.core.api.Assertions.assertThat;

import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import lombok.RequiredArgsConstructor;
import com.savannah.identity.config.IdentityProperties;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;

@RequiredArgsConstructor
public class IdentityConsoleClientSteps {
    private final RegisteredClientRepository clients;
    private final IdentityProperties properties;


    @When("I inspect the Identity Console OAuth client")
    public void inspectConsoleClient() { scenario().client=clients.findByClientId("identity-console");
    }

    @Then("it is a public authorization-code client with S256 PKCE and the configured redirect URI")
    public void verifyConsoleClient() {
        assertThat(scenario().client).isNotNull();
        assertThat(scenario().client.getClientSecret()).isNull();
        assertThat(scenario().client.getClientAuthenticationMethods()).containsExactly(ClientAuthenticationMethod.NONE);
        assertThat(scenario().client.getAuthorizationGrantTypes()).contains(AuthorizationGrantType.AUTHORIZATION_CODE,AuthorizationGrantType.REFRESH_TOKEN);
        assertThat(scenario().client.getClientSettings().isRequireProofKey()).isTrue();
        assertThat(scenario().client.getRedirectUris()).containsExactlyInAnyOrder(properties.oauth2().consoleRedirectUri(),
                properties.oauth2().issuer() + "/swagger-ui/oauth2-redirect.html");
    }
    private final com.savannah.identity.bdd.support.ScenarioContext context;
    private State scenario() { return context.state(State.class, State::new); }
    static class State {
        org.springframework.security.oauth2.server.authorization.client.RegisteredClient client;}
}
