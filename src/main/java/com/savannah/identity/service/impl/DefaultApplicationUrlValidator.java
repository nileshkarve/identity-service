package com.savannah.identity.service.impl;
import com.savannah.identity.config.IdentityProperties;
import com.savannah.identity.service.*;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.Locale;

import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

/** Applies the shared safety rules for application-owned endpoints. */
@Slf4j
public class DefaultApplicationUrlValidator implements ApplicationUrlValidator {

    private static final String URL_ERROR = "Application URLs must be absolute HTTP(S) URLs without whitespace, fragments, or user-info";
    private final boolean requireHttps;

    public DefaultApplicationUrlValidator(boolean requireHttps) {
        this.requireHttps = requireHttps;
    }

    @Override
    @Transactional(readOnly = true)
    public void validate(String loginUrl, String activationUrl, String passwordResetUrl) {
        log.info("Validating application endpoint URLs");
        validateUrl(loginUrl);
        validateUrl(activationUrl);
        validateUrl(passwordResetUrl);
        log.info("Application endpoint URLs passed validation");
    }

    @Override
    @Transactional(readOnly = true)
    public void validateApplicationEmailActivationUrl(String url) {
        log.debug("Checking activation URL shape (present={}, trimmed={}, containsWhitespace={})",
                url != null, url != null && url.equals(url.trim()),
                url != null && url.chars().anyMatch(Character::isWhitespace));
        try {
            validateUrl(url);
        } catch (ApplicationUrlValidationException exception) {
            log.error("Activation URL validation failed: ", exception);
            throw new ApplicationLinkException();
        }
    }

    private void validateUrl(String value) {
        log.debug("Checking application URL shape (present={}, trimmed={}, containsWhitespace={})",
                value != null, value != null && value.equals(value.trim()),
                value != null && value.chars().anyMatch(Character::isWhitespace));
        if (value == null || value.isBlank() || !value.equals(value.trim()) || value.chars().anyMatch(Character::isWhitespace)) {
            throw new ApplicationUrlValidationException(URL_ERROR);
        }
        try {
            URI uri = new URI(value);
            validateParsedUrl(uri);
        } catch (URISyntaxException exception) {
            throw new ApplicationUrlValidationException(URL_ERROR);
        }
    }

    private void validateParsedUrl(URI uri) {
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        log.debug("Checking parsed application URL (scheme={}, hostPresent={}, userInfoPresent={}, fragmentPresent={}, httpsRequired={})",
                scheme, uri.getHost() != null, uri.getRawUserInfo() != null, uri.getRawFragment() != null, requireHttps);
        if ((!scheme.equals("http") && !scheme.equals("https")) || (requireHttps && !scheme.equals("https"))
                || uri.getHost() == null || uri.getHost().isBlank()
                || uri.getRawUserInfo() != null || uri.getRawFragment() != null)
            throw new ApplicationUrlValidationException(URL_ERROR);
    }
}
