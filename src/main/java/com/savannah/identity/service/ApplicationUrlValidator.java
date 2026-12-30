package com.savannah.identity.service;

/** Validates application-owned endpoints before they are persisted or sent over email. */
public interface ApplicationUrlValidator {

    /**
     * Validates the three absolute browser endpoints owned by an application.
     *
     * @param loginUrl application login endpoint
     * @param activationUrl account activation endpoint
     * @param passwordResetUrl password reset endpoint
     * @throws ApplicationUrlValidationException if any endpoint is unsafe or malformed
     */
    void validate(String loginUrl, String activationUrl, String passwordResetUrl);

    void validateApplicationEmailActivationUrl(String url);
}
