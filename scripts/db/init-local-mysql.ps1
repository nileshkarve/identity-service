param(
    [string]$MySqlHost = "127.0.0.1",
    [int]$MySqlPort = 3306,
    [string]$MySqlAdminUser = "root"
)
$ErrorActionPreference = "Stop"
$required = @("IDENTITY_DB_DEV_PASSWORD", "IDENTITY_DB_UAT_PASSWORD", "IDENTITY_DB_PROD_PASSWORD")
foreach ($name in $required) {
    $value = [Environment]::GetEnvironmentVariable($name)
    if ([string]::IsNullOrWhiteSpace($value) -or $value -notmatch '^[A-Za-z0-9_@#%+=.-]{20,}$') {
        throw "$name must be set to a strong 20+ character password using the supported SQL-safe character set."
    }
}
$sql = @"
CREATE DATABASE IF NOT EXISTS ``identity-service-dev`` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_as_ci;
CREATE USER IF NOT EXISTS 'identity-service-dev'@'%' IDENTIFIED BY '$($env:IDENTITY_DB_DEV_PASSWORD)';
ALTER USER 'identity-service-dev'@'%' IDENTIFIED BY '$($env:IDENTITY_DB_DEV_PASSWORD)';
GRANT ALL PRIVILEGES ON ``identity-service-dev``.* TO 'identity-service-dev'@'%';

CREATE DATABASE IF NOT EXISTS ``identity-service-uat`` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_as_ci;
CREATE USER IF NOT EXISTS 'identity-service-uat'@'%' IDENTIFIED BY '$($env:IDENTITY_DB_UAT_PASSWORD)';
ALTER USER 'identity-service-uat'@'%' IDENTIFIED BY '$($env:IDENTITY_DB_UAT_PASSWORD)';
GRANT ALL PRIVILEGES ON ``identity-service-uat``.* TO 'identity-service-uat'@'%';

CREATE DATABASE IF NOT EXISTS ``identity-service`` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_as_ci;
CREATE USER IF NOT EXISTS 'identity-service'@'%' IDENTIFIED BY '$($env:IDENTITY_DB_PROD_PASSWORD)';
ALTER USER 'identity-service'@'%' IDENTIFIED BY '$($env:IDENTITY_DB_PROD_PASSWORD)';
GRANT ALL PRIVILEGES ON ``identity-service``.* TO 'identity-service'@'%';
FLUSH PRIVILEGES;
"@
$sql | mysql --host=$MySqlHost --port=$MySqlPort --user=$MySqlAdminUser --password
