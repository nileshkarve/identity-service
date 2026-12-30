package com.savannah.identity.security;

public enum GoogleRedirectError {
    GOOGLE_OIDC_DISABLED("google_oidc_disabled"),
    GOOGLE_AUTH_FAILED("google_auth_failed"),
    EMAIL_NOT_VERIFIED("email_not_verified"),
    ACCOUNT_LINK_REQUIRED("account_link_required"),
    ACCOUNT_UNAVAILABLE("account_unavailable");

    private final String code;
    GoogleRedirectError(String code) { this.code = code; }
    public String code() { return code; }
}
