package com.savannah.identity.bdd;

import static org.assertj.core.api.Assertions.assertThat;

import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;

public class IdentityConsoleClientSteps {
    @Autowired RegisteredClientRepository clients;
    @Value("${identity.oauth2.console-redirect-uri}") String redirectUri;
    @Value("${identity.oauth2.issuer}") String issuer;
    private org.springframework.security.oauth2.server.authorization.client.RegisteredClient client;

    @When("I inspect the Identity Console OAuth client")
    public void inspectConsoleClient() { client=clients.findByClientId("identity-console");
    }

    @Then("it is a public authorization-code client with S256 PKCE and the configured redirect URI")
    public void verifyConsoleClient() {
        assertThat(client).isNotNull();
        assertThat(client.getClientSecret()).isNull();
        assertThat(client.getClientAuthenticationMethods()).containsExactly(ClientAuthenticationMethod.NONE);
        assertThat(client.getAuthorizationGrantTypes()).contains(AuthorizationGrantType.AUTHORIZATION_CODE,AuthorizationGrantType.REFRESH_TOKEN);
        assertThat(client.getClientSettings().isRequireProofKey()).isTrue();
        assertThat(client.getRedirectUris()).containsExactlyInAnyOrder(redirectUri,
                issuer + "/swagger-ui/oauth2-redirect.html");
    }
}
