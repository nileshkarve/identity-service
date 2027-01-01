@self-service @regression @smoke
Feature: Console self-service HTTP endpoints

  Scenario: Profile and authentication-method APIs enforce identity ownership
    Given an active console password account is ready
    When the console user reads and updates their profile and lists authentication methods
    Then profile and authentication-method responses enforce identity ownership and validation

  Scenario: A console user changes their password over HTTP
    Given an active console password account is ready
    When the console user changes their password over HTTP
    Then the new password authenticates and an incorrect current password is rejected

  Scenario: Application session login issues and clears its scoped cookie over HTTP
    Given an active password account is ready for application "SESSION_HTTP"
    When the user logs in and revokes the application session over HTTP
    Then the application session cookie is issued and cleared on revoke

  Scenario: HTTPS proxy session login issues a secure cookie
    Given an active password account is ready for application "SESSION_PROXY"
    When the user logs in through the HTTPS proxy
