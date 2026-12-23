Feature: Google OAuth authorization-code login
  Scenario: Spring Security completes a Google login through WireMock
    Given Google OAuth is configured for an enabled Savannah application
    When the browser completes Google's authorization-code login
    Then the OAuth callback creates an active account without sending activation mail

  Scenario: Google ID token with a bad signature is rejected
    Given Google OAuth is configured to return an ID token with an invalid signature
    When the browser completes Google's authorization-code login
    Then the OAuth callback rejects the provider response without creating an identity

  Scenario: Google ID token with a mismatched nonce is rejected
    Given Google OAuth is configured to return an ID token with an incorrect nonce
    When the browser completes Google's authorization-code login
    Then the OAuth callback rejects the provider response without creating an identity

  Scenario: Google callback with a mismatched state is rejected
    Given Google OAuth is configured with a mismatched callback state
    When the browser completes Google's authorization-code login
    Then the OAuth callback rejects the provider response without creating an identity
