package com.savannah.identity.config;

import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "identity")
public record IdentityProperties(Console console, ApplicationUrls applicationUrls, OAuth2 oauth2,
        Cors cors, AppSession appSession, Idempotency idempotency, Oidc oidc, Bootstrap bootstrap,
        Activation activation, EmailChange emailChange, Password password, Challenge challenge, Jwt jwt) {
    public IdentityProperties {
        console = console == null ? new Console(null, null, null) : console;
        applicationUrls = applicationUrls == null ? new ApplicationUrls(false) : applicationUrls;
        oauth2 = oauth2 == null ? new OAuth2(null, null, null, null) : oauth2;
        cors = cors == null ? new Cors(null) : cors;
        appSession = appSession == null ? new AppSession(null, null) : appSession;
        idempotency = idempotency == null ? new Idempotency(null, null) : idempotency;
        oidc = oidc == null ? new Oidc(null) : oidc;
        bootstrap = bootstrap == null ? new Bootstrap(null) : bootstrap;
        activation = activation == null ? new Activation(null, null, null) : activation;
        emailChange = emailChange == null ? new EmailChange(null) : emailChange;
        password = password == null ? new Password(null, null, 0, null) : password;
        challenge = challenge == null ? new Challenge(null, null) : challenge;
        jwt = jwt == null ? new Jwt(null, null) : jwt;
    }

    private static String fallback(String value, String defaultValue) { return value == null ? defaultValue : value; }
    private static Duration fallback(Duration value, Duration defaultValue) { return value == null ? defaultValue : value; }

    public record Console(String loginUrl, String activationUrl, String passwordResetUrl) {
        public Console {
            loginUrl = fallback(loginUrl, "http://localhost:3000/login");
            activationUrl = fallback(activationUrl, "http://localhost:3000/activate");
            passwordResetUrl = fallback(passwordResetUrl, "http://localhost:3000/reset-password");
        }
    }
    public record ApplicationUrls(boolean requireHttps) { }
    public record OAuth2(String issuer, Duration accessTokenTtl, String consoleRedirectUri, String consoleAdditionalRedirectUris) {
        public OAuth2 {
            issuer = fallback(issuer, "http://localhost:8081");
            accessTokenTtl = fallback(accessTokenTtl, Duration.ofMinutes(5));
            if (accessTokenTtl.isNegative() || accessTokenTtl.isZero() || accessTokenTtl.compareTo(Duration.ofMinutes(10)) > 0)
                throw new IllegalStateException("OAuth access token TTL must be positive and at most 10 minutes");
            consoleRedirectUri = fallback(consoleRedirectUri, "http://localhost:3000/oauth/callback");
            consoleAdditionalRedirectUris = fallback(consoleAdditionalRedirectUris, "");
        }
    }
    public record Cors(String allowedOrigins) {
        public Cors { allowedOrigins = fallback(allowedOrigins, "http://localhost:3000"); }
    }
    public record AppSession(String hmacKey, Duration ttl) {
        public AppSession {
            hmacKey = fallback(hmacKey, "");
            ttl = fallback(ttl, Duration.ofHours(8));
        }
    }
    public record Idempotency(String hmacKey, Duration lease) {
        public Idempotency {
            hmacKey = fallback(hmacKey, "");
            lease = fallback(lease, Duration.ofMinutes(2));
        }
    }
    public record Oidc(Google google) {
        public Oidc { google = google == null ? new Google(null) : google; }
        public record Google(String expectedIssuer) {
            public Google { expectedIssuer = fallback(expectedIssuer, "https://accounts.google.com"); }
        }
    }
    public record Bootstrap(String adminEmail) {
        public Bootstrap { adminEmail = fallback(adminEmail, ""); }
    }
    public record Activation(Duration tokenTtl, Duration resendCooldown, String baseUrl) {
        public Activation {
            tokenTtl = fallback(tokenTtl, Duration.ofHours(24));
            resendCooldown = fallback(resendCooldown, Duration.ofMinutes(1));
            baseUrl = fallback(baseUrl, "");
        }
    }
    public record EmailChange(String baseUrl) {
        public EmailChange { baseUrl = fallback(baseUrl, ""); }
    }
    public record Password(String resetBaseUrl, Duration resetTtl, int lockThreshold, Duration baseLockDuration) {
        public Password {
            resetBaseUrl = fallback(resetBaseUrl, "");
            resetTtl = fallback(resetTtl, Duration.ofMinutes(15));
            lockThreshold = lockThreshold == 0 ? 5 : lockThreshold;
            baseLockDuration = fallback(baseLockDuration, Duration.ofMinutes(1));
        }
    }
    public record Challenge(Duration accountLinkTtl, Duration emailChangeTtl) {
        public Challenge {
            accountLinkTtl = fallback(accountLinkTtl, Duration.ofMinutes(15));
            emailChangeTtl = fallback(emailChangeTtl, Duration.ofMinutes(30));
        }
    }
    public record Jwt(Local local, Kms kms) {
        public Jwt {
            local = local == null ? new Local(null, null, null) : local;
            kms = kms == null ? new Kms(null, null, null) : kms;
        }
        public record Local(String privateKeyPath, String publicKeyPath, String previousPublicKeyPaths) {
            public Local {
                privateKeyPath = fallback(privateKeyPath, "");
                publicKeyPath = fallback(publicKeyPath, "");
                previousPublicKeyPaths = fallback(previousPublicKeyPaths, "");
            }
        }
        public record Kms(String baseUrl, String keyVersion, String previousKeyVersions) {
            public Kms {
                baseUrl = fallback(baseUrl, "https://cloudkms.googleapis.com");
                keyVersion = fallback(keyVersion, "");
                previousKeyVersions = fallback(previousKeyVersions, "");
            }
        }
    }
}
