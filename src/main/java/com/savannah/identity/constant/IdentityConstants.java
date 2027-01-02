package com.savannah.identity.constant;

public final class IdentityConstants {
    public static final String IDENTITY_CONSOLE = "IDENTITY_CONSOLE";
    public static final String PASSWORD = "PASSWORD";
    public static final String GOOGLE_OIDC = "GOOGLE_OIDC";
    public static final String SHA_256 = "SHA-256";
    public static final String HMAC_SHA_256 = "HmacSHA256";

    public static final String EMAIL_REGEX = "^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$";
    public static final String E164_MOBILE_REGEX = "^\\+[1-9][0-9]{7,14}$";
    public static final String OPTIONAL_E164_MOBILE_REGEX = "^$|^\\+[1-9][0-9]{7,14}$";
    public static final String PREFERRED_LANGUAGE_REGEX = "^(en|hi)(-[A-Za-z]{2})?$";
    public static final String APPLICATION_CODE_REGEX = "[A-Z][A-Z0-9_]{1,63}";
    public static final String APPLICATION_CODE_INPUT_REGEX = "[A-Za-z][A-Za-z0-9_]{1,63}";
    public static final String CLIENT_TYPE_CONFIDENTIAL_BFF = "CONFIDENTIAL_BFF";
    public static final String CLIENT_TYPE_PUBLIC_SPA = "PUBLIC_SPA";
    public static final String CLIENT_TYPE_BFF_MARKER = "BFF";
    public static final String IDENTITY_CONSOLE_CLIENT_ID = "identity-console";
    public static final String RSA = "RSA";
    public static final String RSASSA_PSS = "RSASSA-PSS";
    public static final String MGF1 = "MGF1";
    public static final String HEADER_CORRELATION_ID = "X-Correlation-ID";
    public static final String HEADER_APPLICATION_CONTEXT = "X-Application-Context";
    public static final String HEADER_IDEMPOTENCY_KEY = "Idempotency-Key";
    public static final String HEADER_RETRY_AFTER = "Retry-After";
    public static final String COOKIE_APP_CONTEXT_PREFIX = "APPCTX_";
    public static final String COOKIE_APP_CONTINUATION_PREFIX = "APPCTX_CONT_";
    public static final String MDC_CORRELATION_ID = "correlationId";
    public static final String MDC_ACTOR_ID = "actorId";
    public static final String MDC_CLIENT_ID = "clientId";
    public static final String SCOPE_OPENID = "openid";
    public static final String SCOPE_PROFILE = "profile";
    public static final String SCOPE_EMAIL = "email";
    public static final String SCOPE_IDENTITY_CONSOLE = "identity:console";
    public static final String CLAIM_ACCOUNT_ID = "acct_id";
    public static final String CLAIM_APP = "app";
    public static final String CLAIM_AMR = "amr";
    public static final String CLAIM_CLIENT_ID = "client_id";
    public static final String CLAIM_ROLES = "roles";
    public static final String CLAIM_AZP = "azp";
    public static final String CLAIM_EMAIL_VERIFIED = "email_verified";
    public static final int MIN_PASSWORD_LENGTH = 12;
    public static final int MAX_PASSWORD_LENGTH = 128;
    public static final int MIN_RSA_KEY_BITS = 3072;
    public static final int MIN_HMAC_KEY_BYTES = 32;

    private IdentityConstants() {}
}
