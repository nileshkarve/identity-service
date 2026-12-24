# Savannah Identity Service

Independent shared identity service for Savannah ERP, the Personal App and future applications.

## Technology

- Java 21 and Spring Boot 4.2.1 / Spring Security 7
- Liquibase-owned schema and Hibernate Envers entity history
- MySQL for local, UAT and production; Docker-free H2 for BDD
- Cucumber BDD, WireMock and Spring Boot 4 `RestTestClient`

## Build

Use the Maven Wrapper only.

Linux/macOS:
```bash
./mvnw --version
./mvnw clean verify
```

Windows PowerShell:
```powershell
.\mvnw.cmd --version
.\mvnw.cmd clean verify
```

## Profiles

| Profile | Context path | Database |
|---|---|---|
| `local` | `/dev` | `identity-service-dev` |
| `uat` | `/uat` | `identity-service-uat` |
| `prod` | `/prod` | `identity-service` |
| `bdd` | `/bdd` | ephemeral in-memory H2 |

Supply `IDENTITY_SERVICE_ADMIN_EMAIL`, environment-specific database passwords, `SMTP_USERNAME`, `SMTP_PWD`, and `IDENTITY_APP_SESSION_HMAC_KEY` through environment variables or a secret manager. The session key must be Base64 for at least 32 random bytes (generate with `openssl rand -base64 32`). Never commit credentials or key material.

The `local` profile also requires `IDENTITY_JWT_PRIVATE_KEY_PATH` and `IDENTITY_JWT_PUBLIC_KEY_PATH` pointing to an RSA-3072 PKCS#8 private PEM and matching X.509 public PEM. UAT and production require `IDENTITY_KMS_KEY_VERSION` and Google ADC. The KMS key must be an RSA signing key configured for `RSA_SIGN_PSS_3072_SHA256`.

## Provision local MySQL

Set three independent strong database passwords:
- `IDENTITY_DB_DEV_PASSWORD`
- `IDENTITY_DB_UAT_PASSWORD`
- `IDENTITY_DB_PROD_PASSWORD`

Then run `scripts/db/init-local-mysql.sh` or `scripts/db/init-local-mysql.ps1` using a MySQL administrative account. Database and user identifiers are quoted because their names contain hyphens.

## Initial console bootstrap

At startup, the service seeds `IDENTITY_CONSOLE`, its single public OAuth client, and the two fixed roles. The browser console uses Authorization Code with PKCE S256 and has no client secret. Set `IDENTITY_CONSOLE_OAUTH_REDIRECT_URI` to the console’s exact OAuth callback URL. Other application OAuth clients are created through the audited application API; their BFF registrations remain confidential. The initial administrator is created from `IDENTITY_SERVICE_ADMIN_EMAIL` with a pending console account and a 24-hour activation challenge. The user sets their console password by redeeming the activation link. No in-memory authentication user is configured.

## Hosting the Identity Console

The console can be deployed separately from the service while sharing one browser origin through a reverse proxy. For example, serve the console at `https://identity.example.com/console/` and proxy `/dev/` to Identity Service. The browser sees one origin, so CORS is not needed. Set the registered callback to the exact console callback path, such as `https://identity.example.com/console/oauth/callback`.

The console can also use its own origin, such as `https://console.example.com`, while Identity Service runs at `https://identity.example.com/dev`. These origins are different but same-site because they share a registrable domain. Set `IDENTITY_CONSOLE_OAUTH_REDIRECT_URI=https://console.example.com/oauth/callback` and `IDENTITY_CORS_ALLOWED_ORIGINS=https://console.example.com`. Use explicit HTTPS origins; do not use `*`. CORS is disabled unless an origin is listed. The browser first gets a CSRF token from `/api/v1/csrf`, then logs in at `/api/v1/authentication-sessions`; the service sets an HttpOnly app-context cookie used by `/oauth2/authorize`. Since this client is public, it uses Authorization Code with PKCE S256 and sends no client secret.

| Layout | Browser URLs | CORS | Operations |
|---|---|---|---|
| Same origin | Console and service share scheme, host, and port; paths may differ | Not needed | Configure the reverse proxy to serve the console and route service paths. One public origin simplifies browser configuration. |
| Different origins | For example, `console.example.com` and `identity.example.com` | Credentialed CORS for only the console origin, set with `IDENTITY_CORS_ALLOWED_ORIGINS` | Deploy independently and maintain the allowlist. Keep both endpoints on HTTPS and under the same site so the Lax app-context cookie works in the browser. |

In both layouts, the redirect URI must exactly match the OAuth client registration. Keep browser access tokens in memory rather than persistent browser storage and use a restrictive Content Security Policy. If the console and service must use unrelated sites, a BFF or a service-hosted login flow is a better fit because browsers may block cross-site cookies.

## Auditing

Envers owns database-entity CRUD history using the `_AUDIT` suffix and the `REVINFO` revision entity. `IDENTITY_AUDIT_EVENT` is a separate append-only ledger for security and account-lifecycle events only.
