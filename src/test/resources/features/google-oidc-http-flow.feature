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

  Scenario: Google callback resumes a browser authorization
    Given Google OAuth has a browser authorization continuation
    When the browser completes Google's authorization-code login
    Then the Google callback resumes the original authorization request

  Scenario Outline: Invalid continuation safely returns to application login
    Given Google OAuth receives a "<mode>" continuation
    When the browser completes Google's authorization-code login
    Then the invalid continuation returns to the application login
    Examples:
      | mode              |
      | tampered          |
      | other-application |
      | expired           |

  Scenario: Unverified Google email is rejected through HTTP
    Given Google OAuth returns an unverified email
    When the browser completes Google's authorization-code login
    Then the Google callback rejects unverified email

  Scenario: Active password account requires an explicit Google link
    Given Google OAuth matches an unlinked password account
    When the browser completes Google's authorization-code login
    Then the Google callback requires a password account link

  Scenario: Invalid Google signature invokes the failure handler
    Given Google OAuth returns an invalid token signature with continuation
    When the browser completes Google's authorization-code login
    Then the Google failure handler returns to the application login
