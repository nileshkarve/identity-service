Feature: Google OAuth authorization-code login
  Scenario: Spring Security completes a Google login through WireMock
    Given Google OAuth is configured for an enabled Savannah application
    When the browser completes Google's authorization-code login
    Then the OAuth callback creates an active account without sending activation mail
