package com.savannah.identity.util;
import jakarta.servlet.http.Cookie;


import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.time.Duration;
import java.util.Arrays;
import org.springframework.http.ResponseCookie;

public final class CookieUtils {
    private CookieUtils() { }

    public static String findCookieValue(HttpServletRequest request, String cookieName) {
        return request.getCookies() == null ? null : Arrays.stream(request.getCookies())
                .filter(cookie -> cookieName.equals(cookie.getName())).map(Cookie::getValue)
                .findFirst().orElse(null);
    }

    public static String resolveCookiePath(HttpServletRequest request) {
        return request.getContextPath().isEmpty() ? "/" : request.getContextPath();
    }

    public static void addHttpOnlyLaxCookie(HttpServletRequest request, HttpServletResponse response,
            String name, String value, boolean secure, Duration maxAge) {
        response.addHeader("Set-Cookie", ResponseCookie.from(name, value).httpOnly(true).secure(secure)
                .sameSite("Lax").path(resolveCookiePath(request)).maxAge(maxAge).build().toString());
    }
}
