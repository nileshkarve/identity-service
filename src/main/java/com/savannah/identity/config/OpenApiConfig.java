package com.savannah.identity.config;
import com.savannah.identity.constant.IdentityConstants;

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
    OpenAPI identityOpenApi(IdentityProperties properties) {
        String issuer = properties.oauth2().issuer();
        return new OpenAPI()
                .info(new io.swagger.v3.oas.models.info.Info().title("Savannah Identity Service API").version("1.0.0")
                        .description("Centralized multi-application OAuth2/OIDC identity and account management service."))
                .servers(List.of(new Server().url(issuer)))
                .components(new Components()
                        .addSecuritySchemes("BearerAuth", new SecurityScheme().type(SecurityScheme.Type.HTTP).scheme("bearer").bearerFormat("JWT"))
                        .addSecuritySchemes("IdentityOAuth", identityOauth(issuer))
                        .addSecuritySchemes("BffClientOAuth", bffOauth(issuer))
                        .addSecuritySchemes("BasicAuth", new SecurityScheme().type(SecurityScheme.Type.HTTP).scheme("basic")))
                .addSecurityItem(new SecurityRequirement().addList("BearerAuth"));
    }

    private SecurityScheme identityOauth(String issuer) {
        return new SecurityScheme().type(SecurityScheme.Type.OAUTH2)
                .flows(new OAuthFlows().authorizationCode(new OAuthFlow()
                        .authorizationUrl(issuer + "/oauth2/authorize")
                        .tokenUrl(issuer + "/oauth2/token")
                        .scopes(new Scopes().addString("openid", "Authenticate the user")
                                .addString("profile", "Read profile")
                                .addString("email", "Read the email address")
                                .addString(IdentityConstants.SCOPE_IDENTITY_CONSOLE, "Access the identity console"))));
    }

    private SecurityScheme bffOauth(String issuer) {
        return new SecurityScheme().type(SecurityScheme.Type.OAUTH2)
                .flows(new OAuthFlows().clientCredentials(new OAuthFlow()
                        .tokenUrl(issuer + "/oauth2/token")
                        .scopes(new Scopes().addString(IdentityConstants.SCOPE_IDENTITY_CONSOLE, "Manage console application accounts"))));
    }
}
