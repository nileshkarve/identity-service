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

Supply `IDENTITY_SERVICE_ADMIN_EMAIL`, environment-specific database passwords, `SMTP_USERNAME` and `SMTP_PWD` through environment variables or a secret manager. Never commit credentials or key material.

## Provision local MySQL

Set three independent strong database passwords:
- `IDENTITY_DB_DEV_PASSWORD`
- `IDENTITY_DB_UAT_PASSWORD`
- `IDENTITY_DB_PROD_PASSWORD`

Then run `scripts/db/init-local-mysql.sh` or `scripts/db/init-local-mysql.ps1` using a MySQL administrative account. Database and user identifiers are quoted because their names contain hyphens.

## Initial console bootstrap

At startup, the service seeds only `IDENTITY_CONSOLE` and the two fixed roles. The initial administrator is created from `IDENTITY_SERVICE_ADMIN_EMAIL` with a pending console account and a 24-hour activation challenge. The user sets their console password by redeeming the activation link. No in-memory authentication user is configured.

## Auditing

Envers owns database-entity CRUD history using the `_AUDIT` suffix and the `REVINFO` revision entity. `IDENTITY_AUDIT_EVENT` is a separate append-only ledger for security and account-lifecycle events only.
