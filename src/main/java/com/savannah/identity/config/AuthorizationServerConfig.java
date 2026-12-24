package com.savannah.identity.config;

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
import com.savannah.identity.security.ApplicationContextFilter.AppAuthenticationPrincipal;
import com.savannah.identity.repository.IdentityUserRoleRepository;
import com.savannah.identity.repository.IdentityRoleRepository;
import com.savannah.identity.repository.ApplicationOauthClientRepository;
import com.savannah.identity.repository.ApplicationRepository;
import com.savannah.identity.repository.ApplicationAccountRepository;
import com.savannah.identity.repository.IdentityUserRepository;
import com.savannah.identity.repository.ApplicationAccountAuthMethodRepository;
import com.savannah.identity.repository.ApplicationAuthenticationSessionRepository;
import com.savannah.identity.domain.ApplicationAccountStatus;
import com.savannah.identity.domain.EntityStatus;
import com.savannah.identity.security.ActiveRegisteredClientRepository;
import com.savannah.identity.service.SecurityAuditService;
import com.savannah.identity.domain.AuditEventType;
import com.savannah.identity.domain.AuditOutcome;
import com.savannah.identity.security.JwtSigningProvider;
import com.savannah.identity.security.ProviderJwtEncoder;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import org.springframework.security.oauth2.jwt.JwtEncoder;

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
                        RSAKey key = new RSAKey.Builder(provider.publicKey()).keyID(provider.keyId()).algorithm(JWSAlgorithm.PS256).keyUse(KeyUse.SIGNATURE).build();
                        current = new JWKSet(key);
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
    OAuth2TokenCustomizer<JwtEncodingContext> identityTokenCustomizer(IdentityUserRoleRepository userRoles, IdentityRoleRepository roles, SecurityAuditService audit, ApplicationAuthenticationSessionRepository sessions, ApplicationAccountRepository accounts, IdentityUserRepository users, ApplicationAccountAuthMethodRepository methods) {
        return context -> {
            Object principal = context.getPrincipal().getPrincipal();
            if (!(principal instanceof AppAuthenticationPrincipal app)) return;
            var session = sessions.findById(app.sessionId()).filter(s -> s.isUsableAt(java.time.Instant.now())).orElse(null);
            var account = accounts.findById(app.applicationAccountId()).filter(a -> a.getApplicationId().equals(app.applicationId())).filter(a -> a.getStatus() == ApplicationAccountStatus.ACTIVE).orElse(null);
            var user = users.findById(app.identityUserId()).filter(u -> u.getStatus() == EntityStatus.ACTIVE).orElse(null);
            var method = methods.findByApplicationAccountIdAndMethodType(app.applicationAccountId(), app.authenticationMethod()).filter(m -> m.getStatus() == EntityStatus.ACTIVE).orElse(null);
            if (session == null || account == null || user == null || method == null) {
                audit.recordSystem(AuditEventType.TOKEN_ISSUANCE, AuditOutcome.DENIED, app.identityUserId(), app.applicationAccountId(), app.applicationId(), "oauth-token-account-session-unavailable");
                throw new org.springframework.security.oauth2.core.OAuth2AuthenticationException(new org.springframework.security.oauth2.core.OAuth2Error("invalid_grant"));
            }
            boolean accessToken = OAuth2TokenType.ACCESS_TOKEN.equals(context.getTokenType());
            context.getClaims().subject(app.identityUserId().toString()).claim("acct_id", app.applicationAccountId().toString()).claim("app", app.applicationCode()).claim("amr", java.util.List.of(app.authenticationMethod().equalsIgnoreCase("GOOGLE") ? "federated" : "pwd"));
            if (accessToken) {
                context.getClaims().audience(java.util.List.of(app.applicationCode().toLowerCase(java.util.Locale.ROOT) + "-api"));
                context.getClaims().claim("client_id", context.getRegisteredClient().getClientId()).claim("scope", context.getAuthorizedScopes());
                if ("IDENTITY_CONSOLE".equals(app.applicationCode())) {
                    java.util.List<String> authorities = userRoles.findByIdentityUserId(app.identityUserId()).stream().map(link -> roles.findById(link.getIdentityRoleId()).orElse(null)).filter(java.util.Objects::nonNull).map(role -> role.getRoleCode()).toList();
                    context.getClaims().claim("roles", authorities);
                }
                audit.recordSystem(AuditEventType.TOKEN_ISSUANCE, AuditOutcome.SUCCESS, app.identityUserId(), app.applicationAccountId(), app.applicationId(), "oauth-access-token-issued");
            } else {
                context.getClaims().claim("azp", context.getRegisteredClient().getClientId()).audience(java.util.List.of(context.getRegisteredClient().getClientId()));
            }
        };
    }

    @Bean
    JdbcTemplate jdbcTemplate(DataSource dataSource) {
        return new JdbcTemplate(dataSource);
    }

    @Bean
    JdbcOperations authorizationJdbcOperations(JdbcTemplate jdbcTemplate) {
        Pattern tables = Pattern.compile("(?i)\\b(oauth2_registered_client|oauth2_authorization_consent|oauth2_authorization)\\b");
        return (JdbcOperations) Proxy.newProxyInstance(JdbcOperations.class.getClassLoader(), new Class<?>[]{JdbcOperations.class}, (proxy, method, args) -> {
            Object[] rewritten = args == null ? null : args.clone();
            if (rewritten != null) for (int i = 0; i < rewritten.length; i++) {
                if (rewritten[i] instanceof String sql)
                    rewritten[i] = tables.matcher(sql).replaceAll(m -> m.group().toUpperCase(java.util.Locale.ROOT));
            }
            try {
                return method.invoke(jdbcTemplate, rewritten);
            } catch (InvocationTargetException e) {
                throw e.getCause();
            }
        });
    }

    @Bean
    RegisteredClientRepository registeredClientRepository(JdbcOperations authorizationJdbcOperations, ApplicationOauthClientRepository mappings, ApplicationRepository applications) {
        JdbcRegisteredClientRepository jdbc = new JdbcRegisteredClientRepository(authorizationJdbcOperations);
        return new ActiveRegisteredClientRepository(jdbc, mappings, applications);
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
