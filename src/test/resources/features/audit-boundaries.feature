@audit @regression
Feature: Security event and entity revision audit boundaries
  Scenario: Email change writes operational events separately from Envers history
    Given an identity performs an audited email change
    When the email-change challenge is requested and redeemed
    Then security events and Envers revisions remain in their separate audit stores
