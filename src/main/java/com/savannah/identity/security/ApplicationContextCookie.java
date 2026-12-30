package com.savannah.identity.security;

import com.savannah.identity.util.CookieUtils;
import com.savannah.identity.constant.IdentityConstants;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.time.Duration;
import java.time.Instant;
import java.util.Locale;

public final class ApplicationContextCookie {
    private ApplicationContextCookie() { }

    public static String name(String applicationCode) { return IdentityConstants.COOKIE_APP_CONTEXT_PREFIX + applicationCode.toUpperCase(Locale.ROOT);
    }

    public static void set(HttpServletRequest request, HttpServletResponse response, String applicationCode,
            String reference, Instant expiresAt, Instant now) {
        CookieUtils.addHttpOnlyLaxCookie(request, response, name(applicationCode), reference, request.isSecure(), Duration.between(now, expiresAt));
    }

    public static void clear(HttpServletRequest request, HttpServletResponse response, String applicationCode) {
        CookieUtils.addHttpOnlyLaxCookie(request, response, name(applicationCode), "", request.isSecure(), Duration.ZERO);
    }

}
