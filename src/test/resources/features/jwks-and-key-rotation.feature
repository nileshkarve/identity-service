@jwks @kms @regression
Feature: JWKS key rotation and local verification
  Scenario: JWKS publishes current and previous keys during rollover
    Given a token was issued by the previous signing key
    When the public JWKS is read twice
    Then it contains current and previous key ids and verifies the older token locally

  Scenario: A KMS outage blocks new signing while an older token still verifies locally
    Given a token was issued by the previous signing key and the JWKS is cached
    When KMS is unavailable for a new signature
    Then signing is rejected and the older token still verifies with the cached JWKS
