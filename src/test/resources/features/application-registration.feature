@registration @idempotency @regression
Feature: Passwordless application registration and idempotency
  Scenario: A BFF password registration starts pending and sends one activation email
    Given a registered BFF client for password application registration
    When the BFF submits a passwordless registration
    Then the application account is pending and one activation email was sent

  Scenario: A BFF cannot supply a password or choose another application
    Given a registered BFF client for password application registration
    When the BFF includes an untrusted application code or a password in its request
    Then the untrusted fields are rejected without creating an account

  Scenario: A completed registration replays the saved result
    Given a registered BFF client for password application registration
    When the BFF submits a passwordless registration
    And the same registration is retried with the same idempotency key
    Then the retry replays the original outcome without another email

  Scenario: Reusing an idempotency key with a different request conflicts
    Given a registered BFF client for password application registration
    When the BFF submits a passwordless registration
    And the same key is reused for a different registration
    Then the registration request conflicts

  Scenario: Email failure rolls registration back
    Given a registered BFF client for password application registration
    When the BFF registration email delivery fails
    Then the failed registration leaves no global user or application account

  Scenario: Separate applications use separate password credentials for one global email
    Given a registered BFF client for password application registration
    And a second password application has a separate BFF client
    When the BFF submits a passwordless registration
    And the activation link sets a password for that account
    And the same global email registers for the second application
    Then the global user has two accounts with isolated passwords
