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

  Scenario: Registration survives an SMTP outage
    Given a registered BFF client for password application registration
    When the BFF registration email delivery fails
    Then registration remains accepted and delivery is pending retry

  Scenario: Separate applications use separate password credentials for one global email
    Given a registered BFF client for password application registration
    And a second password application has a separate BFF client
    When the BFF submits a passwordless registration
    And the activation link sets a password for that account
    And the same global email registers for the second application
    Then the global user has two accounts with isolated passwords

  Scenario: An abandoned delivery can repeat the original link without duplicating registration
    Given a registered BFF client for password application registration
    When the BFF submits a passwordless registration
    And the delivery worker recovers a claim abandoned after SMTP acceptance
    Then both deliveries contain the same one-time challenge and the receipt replays

  Scenario: Concurrent identical submissions yield one committed receipt and one activation
    Given a registered BFF client for password application registration
    When two workers submit the identical registration together
    Then the application account is pending and one activation email was sent

  Scenario: Rollback after preparing the response leaves no successful registration
    Given a registered BFF client for password application registration
    When the registration transaction rolls back after preparing the receipt
    Then the account, queued delivery, and registration success roll back together

  Scenario: Only one browser can redeem a registration link at a time
    Given a registered BFF client for password application registration
    When the BFF submits a passwordless registration
    Then only one simultaneous activation request consumes the challenge
