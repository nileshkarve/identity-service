@idempotency @regression
Feature: Idempotency lease recovery
  Scenario: An expired lease can be acquired by a retry after a worker crash
    Given an idempotency request has an expired in-progress lease
    When the same request retries after lease expiry
    Then the request acquires a fresh lease for crash recovery

  Scenario: A concurrent same-fingerprint retry does not execute twice
    Given a request is already executing under an active idempotency lease
    When a concurrent retry arrives with the same fingerprint
    Then the concurrent retry is told the request is in progress

  Scenario: A replaced worker cannot overwrite the current registration result
    Given a request is already executing under an active idempotency lease
    Then a former lease owner cannot complete or fail the renewed request
