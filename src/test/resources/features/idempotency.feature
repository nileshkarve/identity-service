@idempotency @regression
Feature: BFF request idempotency
  Scenario: A completed request replays the saved outcome for the same fingerprint
    Given a fresh idempotency scope
    When the request is completed and retried with the same fingerprint
    Then the original response is replayed without executing the operation again

  Scenario: Reusing an idempotency key with a different fingerprint conflicts
    Given a fresh idempotency scope
    When the same key is submitted with a different fingerprint
    Then the idempotency request is rejected as a conflict
