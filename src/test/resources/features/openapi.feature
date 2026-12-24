Feature: OpenAPI documentation
  Scenario: The BDD OpenAPI document advertises the OAuth and bearer schemes
    When I request the OpenAPI document
    Then the OpenAPI response contains the BDD issuer and OAuth security schemes
