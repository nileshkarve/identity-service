@localization @regression
Feature: Localized API validation errors
  Scenario: Invalid activation input returns a Hindi problem detail
    When an invalid activation link is submitted with Hindi selected
    Then the validation problem response is localized in Hindi
