package com.savannah.identity.bdd.support;
import com.savannah.identity.constant.IdentityConstants;

import com.google.auth.oauth2.AccessToken;
import com.google.auth.oauth2.GoogleCredentials;
import com.savannah.identity.entity.Application;
import com.savannah.identity.entity.ApplicationAccount;
import com.savannah.identity.entity.ApplicationAccountAuthMethod;
import com.savannah.identity.entity.ApplicationAccountStatus;
import com.savannah.identity.entity.ApplicationOauthClient;
import com.savannah.identity.entity.ApplicationPasswordCredential;
import com.savannah.identity.entity.EntityStatus;
import com.savannah.identity.entity.IdentityUser;
import com.savannah.identity.repository.ApplicationAccountAuthMethodRepository;
import com.savannah.identity.repository.ApplicationAccountRepository;
import com.savannah.identity.repository.ApplicationOauthClientRepository;
import com.savannah.identity.repository.ApplicationPasswordCredentialRepository;
import com.savannah.identity.repository.ApplicationRepository;
import com.savannah.identity.repository.IdentityUserRepository;
import com.savannah.identity.security.GoogleCloudKmsJwtSigningProvider;
import com.savannah.identity.service.ApplicationService;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Date;
import java.util.UUID;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

@Component
public class BddFixtures {
    private final ApplicationRepository applications;
    private final ApplicationOauthClientRepository clients;
    private final IdentityUserRepository users;
    private final ApplicationAccountRepository accounts;
    private final ApplicationAccountAuthMethodRepository authMethods;
    private final ApplicationPasswordCredentialRepository credentials;
    private final ApplicationService applicationService;
    private final PasswordEncoder passwordEncoder;

    public BddFixtures(ApplicationRepository applications, ApplicationOauthClientRepository clients,
            IdentityUserRepository users, ApplicationAccountRepository accounts,
            ApplicationAccountAuthMethodRepository authMethods,
            ApplicationPasswordCredentialRepository credentials, ApplicationService applicationService,
            PasswordEncoder passwordEncoder) {
        this.applications = applications;
        this.clients = clients;
        this.users = users;
        this.accounts = accounts;
        this.authMethods = authMethods;
        this.credentials = credentials;
        this.applicationService = applicationService;
        this.passwordEncoder = passwordEncoder;
    }

    public String uniqueCode(String prefix) {
        return prefix.toUpperCase(java.util.Locale.ROOT) + "_"
                + UUID.randomUUID().toString().replace("-", "").substring(0, 12).toUpperCase(java.util.Locale.ROOT);
    }

    public String uniqueEmail(String prefix) {
        return prefix.toLowerCase(java.util.Locale.ROOT) + "-"
                + UUID.randomUUID().toString().replace("-", "").substring(0, 16) + "@identity.test";
    }

    public ApplicationClient createApplicationWithClient(String code, String clientId, String clientType,
            String scopes, String redirectUris) {
        Application application = applications.saveAndFlush(new Application(code, code + " BDD application", appUrl(code, "login"), appUrl(code, "activate"), appUrl(code, "reset-password")));
        ApplicationOauthClient client = clients.saveAndFlush(
                new ApplicationOauthClient(application.getId(), clientId, clientType, scopes, redirectUris));
        return new ApplicationClient(application, client);
    }

    public ApplicationClient createRegisteredApplicationClient(String code, String clientId, String clientType,
            String scopes, String redirectUris) {
        Application application = applications.saveAndFlush(new Application(code, code + " BDD application", appUrl(code, "login"), appUrl(code, "activate"), appUrl(code, "reset-password")));
        ApplicationService.ClientRegistration registration = applicationService.createClientRegistration(
                code, clientId, clientType, scopes, redirectUris);
        return new ApplicationClient(application, registration.client());
    }

    public PasswordAccount createActivePasswordAccount(String code, String email, String rawPassword) {
        Application application = applications.findByCode(code)
                .orElseGet(() -> applications.saveAndFlush(new Application(code, code + " BDD application", appUrl(code, "login"), appUrl(code, "activate"), appUrl(code, "reset-password"))));
        IdentityUser user = users.saveAndFlush(new IdentityUser(email, "BDD Fixture User", null));
        ApplicationAccount account = accounts.saveAndFlush(
                new ApplicationAccount(user.getId(), application.getId(), ApplicationAccountStatus.ACTIVE, Instant.now()));
        authMethods.saveAndFlush(new ApplicationAccountAuthMethod(account.getId(), "PASSWORD", EntityStatus.ACTIVE));
        credentials.saveAndFlush(new ApplicationPasswordCredential(account.getId(),
                passwordEncoder.encode(rawPassword), Instant.now()));
        return new PasswordAccount(application, user, account, rawPassword);
    }

    public static String appUrl(String code, String path) { return "https://" + code.toLowerCase(java.util.Locale.ROOT).replace('_', '-') + ".savannah.test/" + path; }

    public PasswordAccount createActiveConsolePasswordAccount(String prefix) {
        Application console = applications.findByCode(IdentityConstants.IDENTITY_CONSOLE)
                .orElseThrow(() -> new IllegalStateException("The identity console application was not bootstrapped"));
        String email = uniqueEmail(prefix);
        String rawPassword = "Console-Fixture-Password-2026!";
        IdentityUser user = users.saveAndFlush(new IdentityUser(email, "BDD Console User", null));
        ApplicationAccount account = accounts.saveAndFlush(
                new ApplicationAccount(user.getId(), console.getId(), ApplicationAccountStatus.ACTIVE, Instant.now()));
        authMethods.saveAndFlush(new ApplicationAccountAuthMethod(account.getId(), "PASSWORD", EntityStatus.ACTIVE));
        credentials.saveAndFlush(new ApplicationPasswordCredential(account.getId(),
                passwordEncoder.encode(rawPassword), Instant.now()));
        return new PasswordAccount(console, user, account, rawPassword);
    }

    public String extractLinkToken(String message, String parameter) {
        String link = message.lines().filter(line -> line.startsWith("http")).findFirst().orElseThrow();
        String query = URI.create(link).getRawQuery();
        for (String pair : query.split("&")) {
            String[] values = pair.split("=", 2);
            if (URLDecoder.decode(values[0], StandardCharsets.UTF_8).equals(parameter)) {
                return URLDecoder.decode(values.length == 1 ? "" : values[1], StandardCharsets.UTF_8);
            }
        }
        throw new IllegalArgumentException("Link does not contain " + parameter);
    }

    public GoogleCloudKmsJwtSigningProvider createKmsProvider() {
        GoogleCredentials credentials = new GoogleCredentials() {
            @Override
            public AccessToken refreshAccessToken() {
                return new AccessToken("bdd-kms-token", new Date(System.currentTimeMillis() + 60_000));
            }
        };
        return new GoogleCloudKmsJwtSigningProvider("http://127.0.0.1:9562",
                "projects/bdd/locations/global/keyRings/test/cryptoKeys/identity/cryptoKeyVersions/1", "", credentials);
    }

    public record ApplicationClient(Application application, ApplicationOauthClient client) {}
    public record PasswordAccount(Application application, IdentityUser user, ApplicationAccount account,
            String rawPassword) {}
}
