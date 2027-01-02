@rbac @regression
Feature: Console bootstrap and role-based access control
  @bootstrap @smoke
  Scenario: The initial console administrator is seeded, activated and authenticated through the database
    Given the service has bootstrapped only the console and its fixed roles
    When the administrator redeems the activation link with the initial password
    Then the administrator authenticates using the database-backed console account
    And the administrator can inspect the user's Envers revision history
    And the consumed activation token cannot be replayed

  Scenario: The administrator can create, update and validate application-owned browser URLs
    Given an activated console administrator exists
    When the administrator creates and updates an application with its own browser URLs
    Then invalid or unknown application URL fields are rejected as problem details

  Scenario: Console user creation never accepts a plaintext password
    Given an activated console administrator exists
    When the administrator submits a password field during console user creation
    Then the password-bearing creation request is rejected without creating the account

  Scenario: The service user can manage applications but cannot manage users
    Given an activated console administrator exists
    When the administrator creates a console user and the user activates the account
    Then the console user can manage applications but cannot create users

  Scenario: SMTP failure rolls back console user creation
    Given an activated console administrator exists
    When a mail delivery failure occurs while an administrator creates a user
    Then the failed registration leaves no orphaned identity or activation email

  Scenario: Email casing is retained and invalid identity metadata is rejected
    Given an activated console administrator exists
    When the administrator creates a user with mixed-case email and a valid E.164 mobile number
    Then the original email casing is preserved and case-insensitive duplicates and invalid input are rejected
