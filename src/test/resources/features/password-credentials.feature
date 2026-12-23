Feature: Application password lockout
  Scenario: Repeated failures create a temporary lock which can be cleared
    Given an active application account with no failed password attempts
    When five consecutive password failures occur
    Then the account is temporarily locked
    When the account is successfully authenticated
    Then the temporary lock is cleared
