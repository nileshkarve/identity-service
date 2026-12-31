@sessions @regression @smoke
Feature: Application scoped authentication contexts
  Scenario: The same identity receives independent app contexts and revoking one leaves the other active
    Given the user has active Savannah and Personal password accounts
    When the user authenticates separately to Savannah and Personal
    Then each application context resolves only within its own application
    When the Personal context is revoked
    Then Savannah remains authenticated and Personal requires authentication
