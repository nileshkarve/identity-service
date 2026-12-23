Feature: Application password lockout
  Scenario: A password reset changes only the selected application's credential
    Given the same global user has password accounts in Savannah and Personal
    When a password reset is completed for Savannah
    Then only the Savannah credential changes and the reset challenge is single use

  Scenario: An expired password reset challenge is rejected
    Given an active password reset challenge with a past expiry
    When the expired reset challenge is redeemed
    Then the expired challenge is rejected and marked expired

  Scenario: A password reset challenge is revoked at its attempt cap
    Given an active password reset challenge awaiting password selection
    When five invalid password selections are attempted
    Then the challenge is revoked at the attempt limit

  Scenario: Repeated failures create a temporary lock which can be cleared
    Given an active application account with no failed password attempts
    When five consecutive password failures occur
    Then the account is temporarily locked
    When the account is successfully authenticated
    Then the temporary lock is cleared
