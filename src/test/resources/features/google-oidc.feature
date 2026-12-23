Feature: Google OpenID Connect claims
  Scenario: Valid Google identity claims are accepted
    Given valid Google ID token claims
    When the Identity Service validates Google claims
    Then the Google identity claims are accepted

  Scenario: Google email verification is mandatory
    Given Google ID token claims have an unverified email
    When the Identity Service validates Google claims
    Then the Google identity claims are rejected

  Scenario: Google issuer must match the configured issuer
    Given Google ID token claims have an unexpected issuer
    When the Identity Service validates Google claims
    Then the Google identity claims are rejected

  Scenario: Google audience must include the configured client
    Given Google ID token claims have a different audience
    When the Identity Service validates Google claims
    Then the Google identity claims are rejected

  Scenario: Expired Google ID tokens are rejected
    Given Google ID token claims are expired
    When the Identity Service validates Google claims
    Then the Google identity claims are rejected
