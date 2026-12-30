package com.savannah.identity.config;

import java.time.Clock;
import java.time.Instant;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.util.regex.Pattern;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.JdbcOperations;
import javax.sql.DataSource;
import org.springframework.security.oauth2.server.authorization.JdbcOAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.JdbcOAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import com.savannah.identity.repository.IdentityUserRoleRepository;
import com.savannah.identity.repository.IdentityRoleRepository;
import com.savannah.identity.repository.ApplicationOauthClientRepository;
import com.savannah.identity.repository.ApplicationRepository;
import com.savannah.identity.repository.ApplicationAccountRepository;
import com.savannah.identity.repository.IdentityUserRepository;
import com.savannah.identity.repository.ApplicationAccountAuthMethodRepository;
import com.savannah.identity.repository.ApplicationAuthenticationSessionRepository;
import com.savannah.identity.entity.ApplicationAccountStatus;
import com.savannah.identity.entity.EntityStatus;
import com.savannah.identity.security.ActiveRegisteredClientRepository;
import com.savannah.identity.service.SecurityAuditService;
import com.savannah.identity.entity.AuditEventType;
import com.savannah.identity.entity.AuditOutcome;
import com.savannah.identity.security.JwtSigningProvider;
import com.savannah.identity.security.ProviderJwtEncoder;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.userdetails.UserDetails;
import java.util.UUID;

@Configuration
public class AuthorizationServerConfig {
    @Bean
    JWKSource<SecurityContext> jwkSource(JwtSigningProvider provider) {
        return new JWKSource<>() {
            private volatile JWKSet cached;

            @Override
            public java.util.List<com.nimbusds.jose.jwk.JWK> get(com.nimbusds.jose.jwk.JWKSelector selector, SecurityContext context) {
                JWKSet current = cached;
                if (current == null) synchronized (this) {
                    current = cached;
                    if (current == null) {
                        java.util.List<com.nimbusds.jose.jwk.JWK> keys = provider.verificationKeys().stream()
                                .map(key -> (com.nimbusds.jose.jwk.JWK) new RSAKey.Builder(key.publicKey())
                                        .keyID(key.keyId()).algorithm(JWSAlgorithm.PS256).keyUse(KeyUse.SIGNATURE).build())
                                .toList();
                        current = new JWKSet(keys);
                        cached = current;
                    }
                }
                return selector.select(current);
            }
        };
    }

    @Bean
    JwtEncoder jwtEncoder(JwtSigningProvider provider) {
        return new ProviderJwtEncoder(provider);
    }

    @Bean
    AuthorizationServerSettings authorizationServerSettings(@Value("${identity.oauth2.issuer}") String issuer) {
        return AuthorizationServerSettings.builder().issuer(issuer).build();
    }

    @Bean
    OAuth2TokenCustomizer<JwtEncodingContext> identityTokenCustomizer(IdentityUserRoleRepository userRoles, SecurityAuditService audit, ApplicationAuthenticationSessionRepository sessions, Clock clock) {
        return context -> {
            Authentication authentication = context.getPrincipal();
            if (!(authentication.getPrincipal() instanceof UserDetails principal)
                    || !(authentication.getDetails() instanceof String details)) return;
            UUID identityUserId = UUID.fromString(principal.getUsername());
            String[] values = details.split(":", -1);
            if (values.length != 4) throw invalidGrant();
            UUID accountId = parseUuid(values[0]);
            UUID applicationId = parseUuid(values[1]);
            String authenticationMethod = values[2];
            UUID sessionId = parseUuid(values[3]);
            String appCode = sessions.findActiveTokenApplicationCode(sessionId, accountId, identityUserId,
                    applicationId, authenticationMethod, context.getRegisteredClient().getClientId(), Instant.now(clock)).orElse(null);
            if (appCode == null) {
                audit.recordSystem(AuditEventType.TOKEN_ISSUANCE, AuditOutcome.DENIED, identityUserId, accountId, applicationId, "oauth-token-account-session-unavailable");
                throw new org.springframework.security.oauth2.core.OAuth2AuthenticationException(new org.springframework.security.oauth2.core.OAuth2Error("invalid_grant"));
            }
            boolean accessToken = OAuth2TokenType.ACCESS_TOKEN.equals(context.getTokenType());
            context.getClaims()
                    .subject(identityUserId.toString())
                    .claim("acct_id", accountId.toString())
                    .claim("app", appCode)
                    .claim("amr", new java.util.ArrayList<>(java.util.Collections.singletonList(
                            authenticationMethod.equalsIgnoreCase(com.savannah.identity.IdentityConstants.GOOGLE_OIDC) ? "federated" : "pwd")));
            if (accessToken) {
                context.getClaims().audience(new java.util.ArrayList<>(java.util.Collections.singletonList(
                        appCode.toLowerCase(java.util.Locale.ROOT) + "-api")));
                context.getClaims()
                        .claim("client_id", context.getRegisteredClient().getClientId())
                        .claim("scope", new java.util.LinkedHashSet<>(context.getAuthorizedScopes()));
                if (com.savannah.identity.IdentityConstants.IDENTITY_CONSOLE.equals(appCode)) {
                    java.util.List<String> authorities = userRoles.findRoleCodesByIdentityUserId(identityUserId);
                    context.getClaims().claim("roles", authorities);
                }
                audit.recordSystem(AuditEventType.TOKEN_ISSUANCE, AuditOutcome.SUCCESS, identityUserId, accountId, applicationId, "oauth-access-token-issued");
            } else {
                context.getClaims()
                        .claim("azp", context.getRegisteredClient().getClientId())
                        .audience(new java.util.ArrayList<>(java.util.Collections.singletonList(
                                context.getRegisteredClient().getClientId())));
            }
        };
    }

    private static UUID parseUuid(String value) {
        try {
            return UUID.fromString(value);
        } catch (IllegalArgumentException ex) {
            throw invalidGrant();
        }
    }

    private static org.springframework.security.oauth2.core.OAuth2AuthenticationException invalidGrant() {
        return new org.springframework.security.oauth2.core.OAuth2AuthenticationException(
                new org.springframework.security.oauth2.core.OAuth2Error("invalid_grant"));
    }

    @Bean
    JdbcTemplate jdbcTemplate(DataSource dataSource) {
        return new JdbcTemplate(dataSource);
    }

    @Bean
    JdbcOperations authorizationJdbcOperations(JdbcTemplate jdbcTemplate) {
        Pattern tables = Pattern.compile("(?i)\\b(oauth2_registered_client|oauth2_authorization_consent|oauth2_authorization)\\b");
        return (JdbcOperations) Proxy.newProxyInstance(JdbcOperations.class.getClassLoader(), new Class<?>[]{JdbcOperations.class}, (proxy, method, args) -> {
            Object[] rewritten = args;
            if (args != null && args.length > 0 && args[0] instanceof String sql) {
                rewritten = args.clone();
                rewritten[0] = tables.matcher(sql)
                        .replaceAll(match -> match.group().toUpperCase(java.util.Locale.ROOT));
            }
            try {
                return method.invoke(jdbcTemplate, rewritten);
            } catch (InvocationTargetException e) {
                throw e.getCause();
            }
        });
    }

    @Bean
    JdbcRegisteredClientRepository jdbcRegisteredClientRepository(JdbcOperations authorizationJdbcOperations) {
        return new JdbcRegisteredClientRepository(authorizationJdbcOperations);
    }

    @Bean
    @org.springframework.context.annotation.Primary
    RegisteredClientRepository registeredClientRepository(JdbcRegisteredClientRepository jdbc,
            ApplicationOauthClientRepository mappings) {
        return new ActiveRegisteredClientRepository(jdbc, mappings);
    }

    @Bean
    OAuth2AuthorizationService authorizationService(JdbcOperations authorizationJdbcOperations, RegisteredClientRepository clients) {
        return new JdbcOAuth2AuthorizationService(authorizationJdbcOperations, clients);
    }

    @Bean
    OAuth2AuthorizationConsentService authorizationConsentService(JdbcOperations authorizationJdbcOperations, RegisteredClientRepository clients) {
        return new JdbcOAuth2AuthorizationConsentService(authorizationJdbcOperations, clients);
    }
}


