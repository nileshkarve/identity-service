package com.savannah.identity.entity;

public enum OAuthClientType {
    OIDC,
    PUBLIC_SPA,
    CONFIDENTIAL_BFF;

    public boolean requiresRedirect(String redirects) {
        return redirects == null || redirects.isBlank();
    }
}
