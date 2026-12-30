package com.savannah.identity.security;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Duration;
import java.util.Base64;
import java.util.Locale;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.env.Environment;
import org.springframework.http.ResponseCookie;
import org.springframework.stereotype.Component;

@Component
public class ApplicationContinuation {
    private static final Duration TTL = Duration.ofMinutes(10);
    private static final String PATH = "/oauth2/authorize?";
    private final byte[] key;
    private final Clock clock;
    private final boolean secure;

    public ApplicationContinuation(@Value("${identity.app-session.hmac-key}") String key, Clock clock, Environment environment) {
        try { this.key = Base64.getDecoder().decode(key);
        }
        catch (RuntimeException ex) { throw new IllegalStateException("IDENTITY_APP_SESSION_HMAC_KEY must be base64 encoded", ex);
        }
        if (this.key.length < 32) throw new IllegalStateException("IDENTITY_APP_SESSION_HMAC_KEY must contain at least 32 bytes");
        this.clock = clock;
        this.secure = !environment.matchesProfiles("local", "bdd");
    }

    public void save(HttpServletRequest request,HttpServletResponse response, String code, String query) {
        if (query == null || query.contains("\r") || query.contains("\n")) return;
        String payload = code + "\n" + clock.instant().plus(TTL).getEpochSecond() + "\n" + PATH + query;
        String encoded = Base64.getUrlEncoder().withoutPadding().encodeToString(payload.getBytes(StandardCharsets.UTF_8));
        cookie(request, response, code, encoded + "." + sign(encoded), TTL);
    }

    public String consume(HttpServletRequest request, HttpServletResponse response, String code) {
        String name = name(code);
        String value = request.getCookies() == null ? null : java.util.Arrays.stream(request.getCookies())
                .filter(cookie -> name.equals(cookie.getName())).map(jakarta.servlet.http.Cookie::getValue)
                .findFirst().orElse(null);
        clear(request, response, code);
        if (value == null) return null;
        try {
            String[] parts = value.split("\\.", -1);
            if (parts.length != 2 || !MessageDigest.isEqual(sign(parts[0]).getBytes(StandardCharsets.US_ASCII),
                    parts[1].getBytes(StandardCharsets.US_ASCII))) return null;
            String[] payload = new String(Base64.getUrlDecoder().decode(parts[0]), StandardCharsets.UTF_8).split("\n", 3);
            if (payload.length != 3 || !code.equals(payload[0])
                    || clock.instant().getEpochSecond() >= Long.parseLong(payload[1])
                    || !payload[2].startsWith(PATH) || payload[2].contains("\r") || payload[2].contains("\n")) return null;
            return payload[2];
        } catch (IllegalArgumentException invalid) {
            return null;
        }
    }

    public void clear(HttpServletRequest request,HttpServletResponse response, String code) {
        cookie(request, response, code, "", Duration.ZERO);
    }

    private String name(String code) { return "APPCTX_CONT_" + code.toUpperCase(Locale.ROOT); }

    private void cookie(HttpServletRequest request, HttpServletResponse response, String code, String value, Duration age) {
        String path = request.getContextPath().isEmpty() ? "/" : request.getContextPath();
        response.addHeader("Set-Cookie", ResponseCookie.from(name(code), value).httpOnly(true).secure(secure)
                .sameSite("Lax").path(path).maxAge(age).build().toString());
    }

    private String sign(String value) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(mac.doFinal(value.getBytes(StandardCharsets.US_ASCII)));
        } catch (java.security.GeneralSecurityException failure) {
            throw new IllegalStateException("HMAC unavailable", failure);
        }
    }
}
