Feature: External identity account-linking safeguards
  Scenario: Unlinking retains the provider identity as disabled
    Given an external provider identity belongs to a global user
    When that external identity is unlinked
    Then the provider identity is disabled and records its unlink time

  Scenario: A provider subject cannot be transferred to another global user
    Given an external provider identity belongs to a global user
    When a different global user attempts to relink the provider subject
    Then the subject transfer is rejected
