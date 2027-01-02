@activation @regression
Feature: Activation challenge lifecycle and anti-enumeration
  Scenario: Resending for an unknown email returns a generic accepted response
    When the resend endpoint is called for an unknown email
    Then the response is accepted without revealing whether the email exists
