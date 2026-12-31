@kms @regression
Feature: Google Cloud KMS REST contract
  Scenario: The KMS provider caches its public key and signs through the REST API
    Given KMS returns a valid RSA public key and signature
    When the KMS provider loads the key twice and signs a payload
    Then the public key is fetched once and the signing request contains a SHA-256 digest

  Scenario: A KMS signing outage fails closed
    Given KMS returns a 503 signing error
    When the KMS provider attempts to sign a payload
    Then KMS signing fails

  Scenario: A malformed KMS public key fails closed
    Given KMS returns a malformed public key
    When the KMS provider loads the public key
    Then KMS public-key loading fails

  Scenario: A malformed KMS signature fails closed
    Given KMS returns a malformed signature
    When the KMS provider attempts to sign a payload
    Then the malformed successful KMS response is not retried

  Scenario: A KMS request timeout fails closed
    Given KMS delays its response beyond the client timeout
    When the KMS provider attempts to sign a payload
    Then KMS signing fails
