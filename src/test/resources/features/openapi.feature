@openapi @regression @smoke
Feature: OpenAPI documentation
  Scenario: The BDD OpenAPI document advertises Swagger OAuth and fallback schemes
    When I request the OpenAPI document
    Then the OpenAPI response contains the BDD issuer and OAuth security schemes
