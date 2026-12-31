@google-oidc @regression
Feature: Google OpenID Connect claims
  Scenario: Valid Google identity claims are accepted
    Given valid Google ID token claims
    When the Identity Service validates Google claims
    Then the Google identity claims are accepted

  Scenario Outline: Invalid Google claims are rejected
    Given Google ID token claims have "<condition>"
    When the Identity Service validates Google claims
    Then the Google identity claims are rejected

    Examples:
      | condition         |
      | unverified email  |
      | unexpected issuer |
      | different audience |
      | expired token     |
