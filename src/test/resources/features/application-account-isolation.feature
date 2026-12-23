Feature: Application account isolation
  Scenario: Password credentials remain scoped to their own application account
    Given a global identity has separate Savannah and Personal account identifiers
    When separate password credentials are created for both accounts
    Then each credential belongs to only its own application account
