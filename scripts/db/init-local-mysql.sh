#!/usr/bin/env bash
set -euo pipefail

for variable in IDENTITY_DB_DEV_PASSWORD IDENTITY_DB_UAT_PASSWORD IDENTITY_DB_PROD_PASSWORD; do
  value="${!variable:-}"
  if [[ ! "$value" =~ ^[A-Za-z0-9_@#%+=.-]{20,}$ ]]; then
    echo "$variable must be set to a strong 20+ character password using the supported SQL-safe character set." >&2
    exit 2
  fi
done

MYSQL_HOST="${MYSQL_HOST:-127.0.0.1}"
MYSQL_PORT="${MYSQL_PORT:-3306}"
MYSQL_ADMIN_USER="${MYSQL_ADMIN_USER:-root}"

mysql --host="$MYSQL_HOST" --port="$MYSQL_PORT" --user="$MYSQL_ADMIN_USER" --password <<SQL
CREATE DATABASE IF NOT EXISTS `identity-service-dev` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_as_ci;
CREATE USER IF NOT EXISTS 'identity-service-dev'@'%' IDENTIFIED BY '$IDENTITY_DB_DEV_PASSWORD';
ALTER USER 'identity-service-dev'@'%' IDENTIFIED BY '$IDENTITY_DB_DEV_PASSWORD';
GRANT ALL PRIVILEGES ON `identity-service-dev`.* TO 'identity-service-dev'@'%';

CREATE DATABASE IF NOT EXISTS `identity-service-uat` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_as_ci;
CREATE USER IF NOT EXISTS 'identity-service-uat'@'%' IDENTIFIED BY '$IDENTITY_DB_UAT_PASSWORD';
ALTER USER 'identity-service-uat'@'%' IDENTIFIED BY '$IDENTITY_DB_UAT_PASSWORD';
GRANT ALL PRIVILEGES ON `identity-service-uat`.* TO 'identity-service-uat'@'%';

CREATE DATABASE IF NOT EXISTS `identity-service` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_as_ci;
CREATE USER IF NOT EXISTS 'identity-service'@'%' IDENTIFIED BY '$IDENTITY_DB_PROD_PASSWORD';
ALTER USER 'identity-service'@'%' IDENTIFIED BY '$IDENTITY_DB_PROD_PASSWORD';
GRANT ALL PRIVILEGES ON `identity-service`.* TO 'identity-service'@'%';
FLUSH PRIVILEGES;
SQL
