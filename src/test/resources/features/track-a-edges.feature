@security @edge-cases @regression
Feature: Target application security boundaries

  Scenario: Browser authorization requires a target session
    Given a target application for edge flows
    When the target browser requests authorization
    Then the target browser receives a signed continuation

  Scenario: HTTPS proxy authorization issues a secure continuation
    Given a target application for edge flows
    When the target browser requests authorization through the HTTPS proxy

  Scenario: API authorization returns a problem
    Given a target application for edge flows
    When the target API requests authorization
    Then the target API receives an authentication problem

  Scenario: Registration cooldown and renewal
    Given a target application for edge flows
    When the target BFF registers the user
    Then the target activation email is sent
    When the target BFF submits a new registration key
    Then the registration is rate limited without another email
    When the activation cooldown has elapsed and the target BFF registers again
    Then the old challenge is revoked and a fresh target email is sent

  Scenario Outline: Existing account cannot register
    Given a target application for edge flows
    And the target application has a selected "<status>" account
    When the target BFF registers the user
    Then registration conflicts with a denied "account-unavailable" audit
    Examples:
      | status   |
      | ACTIVE   |
      | DISABLED |
      | LOCKED   |

  Scenario Outline: Inactive identity cannot register
    Given a target application for edge flows
    And the target global identity is "<status>"
    When the target BFF registers the user
    Then registration conflicts with a denied "identity-unavailable" audit
    Examples:
      | status   |
      | DISABLED |
      | LOCKED   |

  Scenario Outline: Google requires application context
    When Google initiation is requested with application "<application>"
    Then Google initiation returns invalid application status <status>

    Examples:
      | application | status |
      |             | 400    |
      | UNKNOWN_APP | 404    |

  Scenario: Disabled Google redirects to the target
    Given a target application for edge flows
    And Google is disabled for the target application
    When Google initiation is requested for the target
    Then Google redirects to the disabled target login

  Scenario: Activation resend uses target URL
    Given a target application for edge flows
    When the target BFF registers the user
    Then the target activation email is sent
    When the activation cooldown has elapsed and the target BFF registers again
    And the activation is resent for the target
    Then the target resend email contains its activation URL

  Scenario: Reset uses target URL
    Given a target application for edge flows
    And the target account is active for reset
    When a target password reset is requested
    Then the target reset email contains its reset URL

  Scenario: Corrupt activation URL rolls back registration
    Given a target application for edge flows
    When the target activation URL is corrupted and registration is submitted
    Then the invalid link fails closed without email

  Scenario: Corrupt reset URL fails closed
    Given a target application for edge flows
    And the target account is active for reset
    When the target reset URL is corrupted and reset is requested
    Then the invalid link fails closed without email

  Scenario: Verified Google recovers a pending password signup
    Given a target application for edge flows
    And the target has an unverified pending password account
    When verified Google signs into the target
    Then Google recovers the target account safely

  Scenario: Disabled Google method cannot be reactivated by login
    Given a target application for edge flows
    And the target has a disabled Google method
    When verified Google signs into the target
    Then the disabled Google method remains disabled

  Scenario: Unlinked Google subject cannot be used
    Given a target application for edge flows
    And the target Google identity was unlinked
    When verified Google signs into the target
    Then the unlinked Google identity remains disabled

  Scenario: Active password identity cannot be silently linked
    Given a target application for edge flows
    And the target has an active password identity
    When verified Google signs into the target
    Then Google requires an explicit account link


  Scenario: Inactive application rejects Google initiation
    Given a target application for edge flows
    And the target application is inactive
    When Google initiation is requested for an inactive target
    Then inactive Google initiation returns an invalid application problem

  Scenario: HTTPS-only application URLs
    Given HTTPS-only application URL validation is enabled
    When an HTTP application URL is validated
    Then HTTPS-only application URL validation rejects HTTP
