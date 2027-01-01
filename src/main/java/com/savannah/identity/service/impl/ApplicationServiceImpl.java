package com.savannah.identity.service.impl;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;

import com.savannah.identity.config.IdentityProperties;
import com.savannah.identity.entity.OAuthClientType;
import com.savannah.identity.service.ApplicationService;
import com.savannah.identity.service.ApplicationUrlValidator;
import java.util.LinkedHashSet;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;

import com.savannah.identity.constant.IdentityConstants;

import com.savannah.identity.entity.Application;
import com.savannah.identity.entity.ApplicationOauthClient;
import com.savannah.identity.entity.EntityStatus;
import com.savannah.identity.repository.ApplicationOauthClientRepository;
import com.savannah.identity.repository.ApplicationRepository;

import java.util.Locale;

import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;

import java.time.Duration;
import java.util.UUID;
import java.util.Set;


@Slf4j
@Service
public class ApplicationServiceImpl implements ApplicationService {
    private final ApplicationRepository applications;
    private final ApplicationOauthClientRepository clients;
    private final JdbcRegisteredClientRepository registeredClients;
    private final PasswordEncoder encoder;
    private final Duration accessTokenTtl;
    private final String consoleRedirectUri;
    private final String consoleAdditionalRedirectUris;
    private final String consoleLoginUrl;
    private final String consoleActivationUrl;
    private final String consolePasswordResetUrl;
    private final ApplicationUrlValidator urlValidator;

    public ApplicationServiceImpl(ApplicationRepository applications, ApplicationOauthClientRepository clients, JdbcRegisteredClientRepository registeredClients, PasswordEncoder encoder, ApplicationUrlValidator urlValidator, IdentityProperties properties) {
        this.applications = applications;
        this.clients = clients;
        this.registeredClients = registeredClients;
        this.encoder = encoder;
        this.consoleRedirectUri = properties.oauth2().consoleRedirectUri();
        this.consoleAdditionalRedirectUris = properties.oauth2().consoleAdditionalRedirectUris();
        this.consoleLoginUrl = properties.console().loginUrl();
        this.consoleActivationUrl = properties.console().activationUrl();
        this.consolePasswordResetUrl = properties.console().passwordResetUrl();
        this.urlValidator = urlValidator;
        
        this.accessTokenTtl = properties.oauth2().accessTokenTtl();
    }

    @Transactional
    public void seedConsole() {
        log.info("Seeding identity console application (code={})", IdentityConstants.IDENTITY_CONSOLE);
        urlValidator.validate(consoleLoginUrl, consoleActivationUrl, consolePasswordResetUrl);
        Application console = applications.findByCode(IdentityConstants.IDENTITY_CONSOLE)
                .orElseGet(() -> applications.save(new Application(IdentityConstants.IDENTITY_CONSOLE,
                        "Identity Service Console", consoleLoginUrl, consoleActivationUrl, consolePasswordResetUrl)));
        log.debug("Comparing seeded console endpoints (applicationId={})", console.getId());
        if (!console.getLoginUrl().equals(consoleLoginUrl)
                || !console.getActivationUrl().equals(consoleActivationUrl)
                || !console.getPasswordResetUrl().equals(consolePasswordResetUrl)) {
            console.update(console.getName(), console.getStatus(), consoleLoginUrl, consoleActivationUrl, consolePasswordResetUrl);
        }
        log.info("Seeded identity console application (id={})", console.getId());
    }

    @Transactional
    public void seedConsoleClient() {
        Application console = applications.findByCode(IdentityConstants.IDENTITY_CONSOLE).orElseThrow();
        LinkedHashSet<String> redirectUris = consoleRedirectUris();
        RegisteredClient client = buildConsoleClient(redirectUris);
        registeredClients.save(client);
        String storedRedirectUris = String.join(",", redirectUris);
        ApplicationOauthClient mapping = clients.findByClientId(client.getClientId()).orElse(null);
        if (mapping == null)
            clients.save(new ApplicationOauthClient(console.getId(), client.getClientId(), IdentityConstants.CLIENT_TYPE_PUBLIC_SPA, "openid profile email identity:console", storedRedirectUris));
        else
            mapping.update(IdentityConstants.CLIENT_TYPE_PUBLIC_SPA, "openid profile email identity:console", storedRedirectUris, EntityStatus.ACTIVE);
    }

    private LinkedHashSet<String> consoleRedirectUris() {
        LinkedHashSet<String> redirectUris = new LinkedHashSet<>();
        redirectUris.add(consoleRedirectUri);
        if (consoleAdditionalRedirectUris != null && !consoleAdditionalRedirectUris.isBlank()) {
            for (String uri : consoleAdditionalRedirectUris.split(",")) {
                if (!uri.isBlank()) redirectUris.add(uri.trim());
            }
        }
        return redirectUris;
    }

    private RegisteredClient buildConsoleClient(LinkedHashSet<String> redirectUris) {
        RegisteredClient existing = registeredClients.findByClientId(IdentityConstants.IDENTITY_CONSOLE_CLIENT_ID);
        RegisteredClient.Builder builder = existing == null
                ? RegisteredClient.withId(UUID.randomUUID().toString()).clientId(IdentityConstants.IDENTITY_CONSOLE_CLIENT_ID)
                : RegisteredClient.from(existing);
        builder.clientName("Identity Service Console").clientSecret(null)
                .clientAuthenticationMethods(this::consoleAuthenticationMethods)
                .authorizationGrantTypes(this::consoleGrantTypes)
                .redirectUris(uris -> { uris.clear(); uris.addAll(redirectUris); })
                .scopes(this::consoleScopes)
                .clientSettings(ClientSettings.builder().requireProofKey(true).build())
                .tokenSettings(TokenSettings.builder().accessTokenTimeToLive(accessTokenTtl).reuseRefreshTokens(false).build());
        return builder.build();
    }

    private void consoleAuthenticationMethods(Set<ClientAuthenticationMethod> methods) {
        methods.clear();
        methods.add(ClientAuthenticationMethod.NONE);
    }

    private void consoleGrantTypes(Set<AuthorizationGrantType> grants) {
        grants.clear();
        grants.add(AuthorizationGrantType.AUTHORIZATION_CODE);
        grants.add(AuthorizationGrantType.REFRESH_TOKEN);
    }

    private void consoleScopes(Set<String> scopes) {
        scopes.clear();
        scopes.addAll(Set.of(IdentityConstants.SCOPE_OPENID, IdentityConstants.SCOPE_PROFILE,
                IdentityConstants.SCOPE_EMAIL, IdentityConstants.SCOPE_IDENTITY_CONSOLE));
    }

    @Transactional(readOnly = true)
    public Page<Application> list(Pageable pageable) {
        return applications.findAll(pageable);
    }

    @Transactional
    public Application create(String code, String name, String loginUrl, String activationUrl, String passwordResetUrl) {
        String normalized = code == null ? "" : code.trim().toUpperCase(Locale.ROOT);
        log.info("Creating application (code={})", normalized);
        urlValidator.validate(loginUrl, activationUrl, passwordResetUrl);
        log.debug("Validating application code and name (code={}, namePresent={})", normalized, name != null && !name.isBlank());
        if (!normalized.matches(IdentityConstants.APPLICATION_CODE_REGEX) || name == null || name.isBlank())
            throw new IllegalArgumentException("Application code and name are required");
        log.debug("Checking application code uniqueness (code={})", normalized);
        if (applications.findByCode(normalized).isPresent())
            throw new IllegalStateException("An application with this code already exists");
        Application created = applications.save(new Application(normalized, name.trim(), loginUrl, activationUrl, passwordResetUrl));
        log.info("Created application (id={}, code={})", created.getId(), created.getCode());
        return created;
    }

    @Transactional
    public Application update(String code, String name, EntityStatus status, Boolean googleOidcEnabled,
                              String loginUrl, String activationUrl, String passwordResetUrl) {
        log.info("Updating application (code={})", code);
        urlValidator.validate(loginUrl, activationUrl, passwordResetUrl);
        log.debug("Validating application name and status (code={}, namePresent={}, status={})",
                code, name != null && !name.isBlank(), status);
        Application application = applications.findByCode(code)
                .orElseThrow(() -> new IllegalArgumentException("Application not found"));
        if (name == null || name.isBlank()) throw new IllegalArgumentException("Application name is required");
        application.update(name.trim(), status == null ? application.getStatus() : status,
                loginUrl, activationUrl, passwordResetUrl);
        log.debug("Applying Google OIDC setting (code={}, configured={})", code, googleOidcEnabled != null);
        if (googleOidcEnabled != null) application.setGoogleOidcEnabled(googleOidcEnabled);
        log.info("Updated application (id={}, code={})", application.getId(), application.getCode());
        return application;
    }

    @Transactional
    public ClientRegistration createClientRegistration(String code, String clientId, String clientType, String scopes, String redirectUris) {
        Application app = applications.findByCode(code).orElseThrow(() -> new IllegalArgumentException("Application not found"));
        validateNewClient(app, clientId, clientType, scopes, redirectUris);
        String secret = OAuthClientType.valueOf(clientType) == OAuthClientType.PUBLIC_SPA
                ? null : UUID.randomUUID().toString() + UUID.randomUUID();
        RegisteredClient.Builder registration = newClientBuilder(clientId, clientType, secret);
        addGrantTypes(registration, clientType, redirectUris, scopes);
        if (scopes != null) for (String scope : scopes.split("\\s+")) if (!scope.isBlank()) registration.scope(scope);
        ApplicationOauthClient saved = clients.save(new ApplicationOauthClient(app.getId(), clientId, clientType, scopes, redirectUris));
        registeredClients.save(registration.build());
        return new ClientRegistration(saved, secret);
    }

    private void validateNewClient(Application app, String clientId, String clientType, String scopes, String redirectUris) {
        if (clientId == null || clientId.isBlank() || clientType == null || clientType.isBlank())
            throw new IllegalArgumentException("Client identifier and type are required");
        if (clients.findByClientId(clientId).isPresent())
            throw new IllegalStateException("OAuth client is already mapped");
        if (OAuthClientType.valueOf(clientType) == OAuthClientType.OIDC) {
            throw new IllegalArgumentException("Federation mappings require provider configuration");
        }
        if (OAuthClientType.valueOf(clientType).requiresRedirect(redirectUris))
            throw new IllegalArgumentException("Browser BFF clients require exact redirect URIs");
        validateScopes(app.getCode(), scopes);
    }


    private RegisteredClient.Builder newClientBuilder(String clientId, String clientType, String secret) {
        if (OAuthClientType.valueOf(clientType) == OAuthClientType.PUBLIC_SPA) {
            return RegisteredClient.withId(UUID.randomUUID().toString())
                    .clientId(clientId).clientName(clientId)
                    .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
                    .clientSettings(ClientSettings.builder().requireProofKey(true).build())
                    .tokenSettings(TokenSettings.builder().accessTokenTimeToLive(accessTokenTtl).build());
        }
        return RegisteredClient.withId(UUID.randomUUID().toString())
                .clientId(clientId).clientName(clientId).clientSecret(encoder.encode(secret))
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_POST)
                .clientSettings(ClientSettings.builder().requireProofKey(true).build())
                .tokenSettings(TokenSettings.builder().accessTokenTimeToLive(accessTokenTtl).reuseRefreshTokens(false).build());
    }

    private void addGrantTypes(RegisteredClient.Builder registration, String clientType, String redirectUris, String scopes) {
        if (OAuthClientType.valueOf(clientType) == OAuthClientType.PUBLIC_SPA) {
            registration.authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE);
            for (String uri : redirectUris.split(",", -1)) {
                registration.redirectUri(exactRedirect(uri.trim()));
            }
            return;
        }
        if (redirectUris != null && !redirectUris.isBlank()) {
            for (String uri : redirectUris.split("\\s*,\\s*")) registration.redirectUri(exactRedirect(uri));
            registration.authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                    .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN);
            if (allowsRegistration(scopes)) {
                registration.authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS);
            }
        } else {
            throw new IllegalArgumentException("Redirect URI required");
        }
    }

    @Transactional(readOnly = true)
    public Page<ApplicationOauthClient> listClients(String code, Pageable pageable) {
        Application app = applications.findByCode(code).orElseThrow(() -> new IllegalArgumentException("Application not found"));
        return clients.findByApplicationId(app.getId(), pageable);
    }

    @Transactional
    public ApplicationOauthClient updateClient(String code, String clientId, String clientType, String scopes, String redirectUris, EntityStatus status) {
        Application app = applications.findByCode(code).orElseThrow(() -> new IllegalArgumentException("Application not found"));
        ApplicationOauthClient client = clients.findByClientId(clientId).filter(value -> value.getApplicationId().equals(app.getId()))
                .orElseThrow(() -> new IllegalArgumentException("OAuth client mapping not found"));
        String effectiveRedirects = redirectUris == null ? client.getRedirectUris() : redirectUris;
        if (!client.getClientType().equals(clientType)) {
            throw new IllegalArgumentException("OAuth client type is immutable");
        }
        validateUpdatedClient(app, clientType, scopes, effectiveRedirects);
        updateRegisteredClient(clientId, scopes, effectiveRedirects, OAuthClientType.valueOf(clientType));
        client.update(clientType, scopes, effectiveRedirects, status == null ? client.getStatus() : status);
        return client;
    }

    private void validateUpdatedClient(Application app, String clientType, String scopes, String effectiveRedirects) {
        if (clientType == null || clientType.isBlank()) throw new IllegalArgumentException("Client type is required");
        if (OAuthClientType.valueOf(clientType) == OAuthClientType.OIDC) {
            throw new IllegalArgumentException("Federation mappings require provider configuration");
        }
        if (OAuthClientType.valueOf(clientType).requiresRedirect(effectiveRedirects))
            throw new IllegalArgumentException("Browser BFF clients require exact redirect URIs");
        validateScopes(app.getCode(), scopes);
    }

    private void updateRegisteredClient(String clientId, String scopes, String effectiveRedirects, OAuthClientType type) {
        RegisteredClient existing = registeredClients.findByClientId(clientId);
        if (existing == null) throw new IllegalStateException("Registered OAuth client is missing");
        RegisteredClient.Builder registration = RegisteredClient.from(existing);
        reconcilePolicy(registration, existing, type, scopes);
        registration.redirectUris(values -> {
            values.clear();
            if (effectiveRedirects != null)
                for (String uri : effectiveRedirects.split("\\s*,\\s*")) if (!uri.isBlank()) values.add(exactRedirect(uri));
        });
        registration.scopes(values -> {
            values.clear();
            if (scopes != null) for (String scope : scopes.split("\\s+")) if (!scope.isBlank()) values.add(scope);
        });
        registeredClients.save(registration.build());
    }

    private void reconcilePolicy(RegisteredClient.Builder builder, RegisteredClient existing, OAuthClientType type, String scopes) {
        builder.clientAuthenticationMethods(Set::clear);
        builder.authorizationGrantTypes(Set::clear);
        builder.authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE);
        builder.clientSettings(ClientSettings.withSettings(existing.getClientSettings().getSettings()).requireProofKey(true).build());
        if (type == OAuthClientType.PUBLIC_SPA) {
            builder.clientSecret(null).clientSecretExpiresAt(null).clientAuthenticationMethod(ClientAuthenticationMethod.NONE);
            return;
        }
        builder.clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC);
        builder.clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_POST);
        builder.authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN);
        if (allowsRegistration(scopes)) {
            builder.authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS);
        }
    }

    private boolean allowsRegistration(String scopes) {
        return scopes != null && java.util.Arrays.stream(scopes.split("\\s+"))
                .anyMatch(scope -> scope.endsWith(":accounts.register"));
    }

    private String exactRedirect(String value) {
        java.net.URI uri = java.net.URI.create(value);
        if (!"https".equalsIgnoreCase(uri.getScheme()) || uri.getHost() == null
                || uri.getRawUserInfo() != null || uri.getRawFragment() != null || value.contains("*")) {
            throw new IllegalArgumentException("Exact HTTPS redirect required");
        }
        return value;
    }

    private static void validateScopes(String applicationCode, String scopes) {
        if (scopes == null || scopes.isBlank()) return;
        String prefix = applicationCode.toLowerCase(Locale.ROOT) + ":";
        for (String scope : scopes.split("\\s+"))
            if (!Set.of(IdentityConstants.SCOPE_OPENID, IdentityConstants.SCOPE_PROFILE, IdentityConstants.SCOPE_EMAIL).contains(scope) && !scope.startsWith(prefix))
                throw new IllegalArgumentException("OAuth scopes must be application-specific");
    }


}
