package com.savannah.identity.config;

import io.swagger.v3.oas.models.Components;
import io.swagger.v3.oas.models.OpenAPI;
import io.swagger.v3.oas.models.security.OAuthFlow;
import io.swagger.v3.oas.models.security.OAuthFlows;
import io.swagger.v3.oas.models.security.Scopes;
import io.swagger.v3.oas.models.security.SecurityRequirement;
import io.swagger.v3.oas.models.security.SecurityScheme;
import io.swagger.v3.oas.models.servers.Server;
import java.util.List;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class OpenApiConfig {
    @Bean
    OpenAPI identityOpenApi(@Value("${identity.oauth2.issuer}") String issuer) {
        SecurityScheme identityOAuth = new SecurityScheme().type(SecurityScheme.Type.OAUTH2)
                .flows(new OAuthFlows().authorizationCode(new OAuthFlow()
                        .authorizationUrl(issuer + "/oauth2/authorize")
                        .tokenUrl(issuer + "/oauth2/token")
                        .scopes(new Scopes().addString("openid", "Authenticate the user")
                                .addString("profile", "Read profile")
                                .addString("email", "Read the email address")
                                .addString("identity:console", "Access the identity console"))));
        SecurityScheme bffClientOAuth = new SecurityScheme().type(SecurityScheme.Type.OAUTH2)
                .flows(new OAuthFlows().clientCredentials(new OAuthFlow()
                        .tokenUrl(issuer + "/oauth2/token")
                        .scopes(new Scopes().addString("identity:console", "Manage console application accounts"))));
        return new OpenAPI()
                .servers(List.of(new Server().url(issuer)))
                .components(new Components()
                        .addSecuritySchemes("BearerAuth", new SecurityScheme().type(SecurityScheme.Type.HTTP).scheme("bearer").bearerFormat("JWT"))
                        .addSecuritySchemes("IdentityOAuth", identityOAuth)
                        .addSecuritySchemes("BffClientOAuth", bffClientOAuth)
                        .addSecuritySchemes("BasicAuth", new SecurityScheme().type(SecurityScheme.Type.HTTP).scheme("basic")))
                .addSecurityItem(new SecurityRequirement().addList("BearerAuth"));
    }
}
