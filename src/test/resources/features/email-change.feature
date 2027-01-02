@email-change @regression
Feature: Verified email change
  Scenario: An identity confirms a new email address with a one-time challenge
    Given an authenticated identity requests an email change
    When the identity requests confirmation at the new email address
    Then the new address receives a one-time email-change challenge
    When the identity redeems the email-change challenge
    Then the new address is verified and the old address can no longer authenticate
    And the consumed email-change challenge cannot be used again

  Scenario: An email address already owned by another identity cannot be claimed
    Given another identity already owns the requested email address
    When the identity requests the already-owned email address
    Then the request is rejected without sending a challenge
