@oauth @console @regression @smoke
Feature: Identity Console public client
  Scenario: The console uses authorization code with S256 PKCE and no client secret
    When I inspect the Identity Console OAuth client
    Then it is a public authorization-code client with S256 PKCE and the configured redirect URI
