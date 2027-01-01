package com.savannah.identity.config;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSelector;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import org.springframework.context.annotation.Primary;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;

import com.savannah.identity.constant.IdentityConstants;

import java.time.Clock;
import java.time.Instant;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.regex.Pattern;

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
import com.savannah.identity.repository.ApplicationOauthClientRepository;
import com.savannah.identity.repository.ApplicationAuthenticationSessionRepository;
import com.savannah.identity.security.ActiveRegisteredClientRepository;
import com.savannah.identity.service.SecurityAuditService;
import com.savannah.identity.entity.AuditEventType;
import com.savannah.identity.entity.AuditOutcome;
import com.savannah.identity.security.JwtSigningProvider;
import com.savannah.identity.security.ProviderJwtEncoder;
import com.savannah.identity.security.GoogleCloudKmsJwtSigningProvider;
import com.savannah.identity.service.impl.DefaultApplicationUrlValidator;
import com.savannah.identity.service.ApplicationUrlValidator;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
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
            public List<JWK> get(JWKSelector selector, SecurityContext context) {
                JWKSet current = cached;
                if (current == null) synchronized (this) {
                    current = cached;
                    if (current == null) {
                        List<JWK> keys = provider.verificationKeys().stream()
                                .map(key -> (JWK) new RSAKey.Builder(key.publicKey())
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
    AuthorizationServerSettings authorizationServerSettings(IdentityProperties properties) {
        return AuthorizationServerSettings.builder().issuer(properties.oauth2().issuer()).build();
    }

    @Bean
    @ConditionalOnMissingBean(JwtSigningProvider.class)
    JwtSigningProvider googleCloudKmsJwtSigningProvider(IdentityProperties properties) {
        var kms = properties.jwt().kms();
        return new GoogleCloudKmsJwtSigningProvider(kms.baseUrl(), kms.keyVersion(), kms.previousKeyVersions());
    }

    @Bean
    ApplicationUrlValidator applicationUrlValidator(IdentityProperties properties) {
        return new DefaultApplicationUrlValidator(properties.applicationUrls().requireHttps());
    }

    @Bean
    OAuth2TokenCustomizer<JwtEncodingContext> identityTokenCustomizer(IdentityUserRoleRepository userRoles,
            SecurityAuditService audit, ApplicationAuthenticationSessionRepository sessions, Clock clock) {
        return context -> customizeClaims(context, userRoles, audit, sessions, clock);
    }

    private void customizeClaims(JwtEncodingContext context, IdentityUserRoleRepository userRoles,
            SecurityAuditService audit, ApplicationAuthenticationSessionRepository sessions, Clock clock) {
        if (org.springframework.security.oauth2.core.AuthorizationGrantType.CLIENT_CREDENTIALS.equals(context.getAuthorizationGrantType())) {
            customizeRegistration(context);
            return;
        }
        TokenSubject subject = tokenSubject(context, audit, sessions, clock);
        if (subject == null) throw invalidGrant();
        context.getClaims().subject(subject.userId().toString())
                .claim(IdentityConstants.CLAIM_ACCOUNT_ID, subject.accountId().toString())
                .claim(IdentityConstants.CLAIM_APP, subject.appCode())
                .claim(IdentityConstants.CLAIM_AMR, new ArrayList<>(Collections.singletonList(
                        subject.method().equalsIgnoreCase(IdentityConstants.GOOGLE_OIDC) ? "federated" : "pwd")));
        if (OAuth2TokenType.ACCESS_TOKEN.equals(context.getTokenType()))
            accessClaims(context, userRoles, subject);
        else idClaims(context);
    }

    private void customizeRegistration(JwtEncodingContext context) {
        var scopes = context.getAuthorizedScopes();
        if (scopes.size() != 1 || !scopes.iterator().next().endsWith(":accounts.register")) {
            throw invalidGrant();
        }
        String clientId = context.getRegisteredClient().getClientId();
        context.getClaims().subject(clientId).claim(IdentityConstants.CLAIM_CLIENT_ID, clientId)
                .claim("grant_type", "client_credentials")
                .claim("purpose", "registration")
                .audience(List.of("identity-registration"));
    }

    private TokenSubject tokenSubject(JwtEncodingContext context, SecurityAuditService audit,
            ApplicationAuthenticationSessionRepository sessions, Clock clock) {
        Authentication authentication = context.getPrincipal();
        if (!(authentication.getPrincipal() instanceof UserDetails principal)
                || !(authentication.getDetails() instanceof String details)) return null;
        UUID userId = UUID.fromString(principal.getUsername());
        var grant = grantContext(details);
        String appCode = sessions.findActiveTokenApplicationCode(grant.sessionId(), grant.accountId(), userId,
                grant.applicationId(), grant.method(), context.getRegisteredClient().getClientId(), Instant.now(clock)).orElse(null);
        requireTokenApplication(appCode, audit, userId, grant.accountId(), grant.applicationId());
        return new TokenSubject(userId, grant.accountId(), grant.applicationId(), grant.method(), appCode);
    }

    private com.savannah.identity.security.ApplicationGrantContext grantContext(String details) {
        try {
            return java.util.Objects.requireNonNull(com.savannah.identity.security.ApplicationGrantContext.decode(details));
        } catch (RuntimeException invalid) {
            throw invalidGrant();
        }
    }

    private void requireTokenApplication(String appCode, SecurityAuditService audit, UUID userId, UUID accountId,
            UUID applicationId) {
        if (appCode == null) {
            audit.recordSystem(AuditEventType.TOKEN_ISSUANCE, AuditOutcome.DENIED, userId, accountId,
                    applicationId, "oauth-token-account-session-unavailable");
            throw invalidGrant();
        }
    }

    private void accessClaims(JwtEncodingContext context, IdentityUserRoleRepository userRoles,
            TokenSubject subject) {
        context.getClaims().audience(new ArrayList<>(Collections.singletonList(
                subject.appCode().toLowerCase(Locale.ROOT) + "-api")));
        context.getClaims().claim("application_id", subject.applicationId().toString())
                .claim(IdentityConstants.CLAIM_CLIENT_ID, context.getRegisteredClient().getClientId())
                .claim("scope", new LinkedHashSet<>(context.getAuthorizedScopes()));
        if (IdentityConstants.IDENTITY_CONSOLE.equals(subject.appCode())) {
            List<String> authorities = userRoles.findRoleCodesByIdentityUserId(subject.userId());
            context.getClaims().claim(IdentityConstants.CLAIM_ROLES, authorities);
        }

    }

    private void idClaims(JwtEncodingContext context) {
        context.getClaims().claim(IdentityConstants.CLAIM_AZP, context.getRegisteredClient().getClientId())
                .audience(new ArrayList<>(Collections.singletonList(context.getRegisteredClient().getClientId())));
    }

    private record TokenSubject(UUID userId, UUID accountId, UUID applicationId, String method, String appCode) { }


    private static OAuth2AuthenticationException invalidGrant() {
        return new OAuth2AuthenticationException(
                new OAuth2Error("invalid_grant"));
    }

    @Bean
    JdbcTemplate jdbcTemplate(DataSource dataSource) {
        return new JdbcTemplate(dataSource);
    }

    @Bean
    JdbcOperations authorizationJdbcOperations(JdbcTemplate jdbcTemplate) {
        Pattern tables = Pattern.compile("(?i)\\b(oauth2_registered_client|oauth2_authorization_consent|oauth2_authorization)\\b");
        return (JdbcOperations) Proxy.newProxyInstance(JdbcOperations.class.getClassLoader(),
                new Class<?>[]{JdbcOperations.class},
                (proxy, method, args) -> invokeJdbc(jdbcTemplate, tables, method, args));
    }

    private Object invokeJdbc(JdbcTemplate jdbcTemplate, Pattern tables, Method method, Object[] args) throws Throwable {
        Object[] rewritten = args;
        if (args != null && args.length > 0 && args[0] instanceof String sql) {
            rewritten = args.clone();
            rewritten[0] = tables.matcher(sql).replaceAll(match -> match.group().toUpperCase(Locale.ROOT));
        }
        try { return method.invoke(jdbcTemplate, rewritten); }
        catch (InvocationTargetException e) { throw e.getCause(); }
    }

    @Bean
    JdbcRegisteredClientRepository jdbcRegisteredClientRepository(JdbcOperations authorizationJdbcOperations) {
        return new JdbcRegisteredClientRepository(authorizationJdbcOperations);
    }

    @Bean
    @Primary
    RegisteredClientRepository registeredClientRepository(JdbcRegisteredClientRepository jdbc,
            ApplicationOauthClientRepository mappings) {
        return new ActiveRegisteredClientRepository(jdbc, mappings);
    }

    @Bean
    OAuth2AuthorizationService authorizationService(JdbcOperations authorizationJdbcOperations,
            RegisteredClientRepository clients, SecurityAuditService audit, org.springframework.transaction.PlatformTransactionManager transactions) {
        var delegate = new JdbcOAuth2AuthorizationService(authorizationJdbcOperations, clients);
        return new AuditedAuthorizationService(delegate, audit, transactions);
    }

    @Bean
    OAuth2AuthorizationConsentService authorizationConsentService(JdbcOperations authorizationJdbcOperations, RegisteredClientRepository clients) {
        return new JdbcOAuth2AuthorizationConsentService(authorizationJdbcOperations, clients);
    }
}


