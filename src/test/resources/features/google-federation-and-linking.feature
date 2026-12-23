Feature: Application-scoped Google federation and account linking
  Scenario: Savannah Google registration activates only its application account
    Given a Savannah application with Google sign-in enabled
    When a verified Google identity registers for that application
    Then the account is active with Google enabled and no activation email

  Scenario: Google remains disabled for Personal when the application policy is disabled
    Given a Personal application with Google sign-in disabled
    When the Google identity attempts registration
    Then the Personal account is not created and Google remains disabled

  Scenario: A matching email alone cannot link an external identity
    Given an existing password identity has not linked a Google subject
    When Google registration uses only the matching email
    Then the external identity is not linked by email matching

  Scenario: Linking requires proof, unlink keeps history, and relinking requires fresh proof
    Given an active application account requests an account-link challenge
    When the owner completes the challenge with a verified Google identity
    Then the identity is linked, can be disabled, and can be relinked after fresh proof

  Scenario: A Google subject cannot transfer to another global identity
    Given a Google subject is already linked to another global identity
    When a different identity proves an account-link challenge for that subject
    Then the provider subject remains with its original identity

  Scenario: A globally disabled identity is blocked from Google login across applications
    Given a globally disabled Google identity has accounts in two enabled applications
    When the identity attempts Google login to either application
    Then Google login is rejected for both application accounts

  Scenario: A globally locked identity is blocked from Google login across applications
    Given a globally locked Google identity has accounts in two enabled applications
    When the identity attempts Google login to either application
    Then Google login is rejected for both application accounts

  Scenario: Disabling one application account does not disable another application account
    Given one Google application account is disabled while another remains enabled
    When the identity retries Google login in each application
    Then only the disabled application account is blocked
