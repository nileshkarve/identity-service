package com.savannah.identity.security;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.time.Duration;
import java.time.Instant;
import java.util.Locale;
import org.springframework.http.ResponseCookie;

public final class ApplicationContextCookie {
    private ApplicationContextCookie() { }

    public static String name(String applicationCode) { return "APPCTX_" + applicationCode.toUpperCase(Locale.ROOT);
    }

    public static void set(HttpServletRequest request, HttpServletResponse response, String applicationCode,
            String reference, Instant expiresAt) {
        String cookie = ResponseCookie.from(name(applicationCode), reference).httpOnly(true).secure(request.isSecure())
                .sameSite("Lax").path(path(request)).maxAge(Duration.between(Instant.now(), expiresAt)).build().toString();
        response.addHeader("Set-Cookie", cookie);
    }

    public static void clear(HttpServletRequest request, HttpServletResponse response, String applicationCode) {
        String cookie = ResponseCookie.from(name(applicationCode), "").httpOnly(true).secure(request.isSecure())
                .sameSite("Lax").path(path(request)).maxAge(Duration.ZERO).build().toString();
        response.addHeader("Set-Cookie", cookie);
    }

    private static String path(HttpServletRequest request) {
        return request.getContextPath().isEmpty() ? "/" : request.getContextPath();
    }
}
