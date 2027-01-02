@oauth @regression
Feature: OAuth token claims and authorization-code protections
  Scenario: A PKCE authorization code issues app-scoped claims and rotates refresh tokens
    Given an active application account and confidential BFF client
    When the user completes authorization code login with S256 PKCE
    Then the access token contains the identity and application claims
    When the user refreshes the access token
    Then the refresh token rotates and the previous refresh token is rejected

  Scenario: The authorization endpoint rejects a request without S256 PKCE
    Given an active application account and confidential BFF client
    When the user requests authorization without a PKCE challenge
    Then authorization is rejected

  Scenario: The authorization endpoint rejects a redirect URI that does not match exactly
    Given an active application account and confidential BFF client
    When the user requests authorization with a different redirect URI
    Then authorization is rejected

  Scenario: The token endpoint rejects an invalid PKCE verifier
    Given an active application account and confidential BFF client
    When the user requests an authorization code with valid S256 PKCE
    Then an invalid PKCE verifier is rejected

  Scenario: A successfully exchanged authorization code cannot be replayed
    Given an active application account and confidential BFF client
    When the user completes authorization code login with S256 PKCE
    Then the authorization code cannot be used a second time

  Scenario: Console access tokens contain database-backed role claims
    Given an active console account with the administrator role
    When the user completes console authorization with S256 PKCE
    Then the console access token contains the administrator role
    And the console access token authorizes the current-user and administrator APIs

  Scenario: A BFF client-credentials token can register an application account over HTTP
    Given an active application account and confidential BFF client
    When the BFF obtains a client-credentials token and submits registration over HTTP
    Then the client-credentials token authorizes internal registration

  Scenario: Google OIDC authentication is reported as federated in the access token
    Given an active Google OIDC account and confidential BFF client
    When the user completes authorization code login with S256 PKCE
    Then the access token authentication method is federated
