package com.savannah.identity.security;
import com.savannah.identity.config.IdentityProperties;
import com.savannah.identity.util.CryptoUtils;
import com.savannah.identity.util.CookieUtils;
import com.savannah.identity.constant.IdentityConstants;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Duration;
import java.util.Base64;
import java.util.Locale;
import org.springframework.core.env.Environment;
import org.springframework.stereotype.Component;

@Component
public class ApplicationContinuation {
    private static final Duration TTL = Duration.ofMinutes(10);
    private static final String PATH = "/oauth2/authorize?";
    private final byte[] key;
    private final Clock clock;
    private final boolean secure;

    public ApplicationContinuation(Clock clock, Environment environment, IdentityProperties properties) {
        this.key = CryptoUtils.decodeBase64Key(properties.appSession().hmacKey(), 32, "IDENTITY_APP_SESSION_HMAC_KEY");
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
        String value = CookieUtils.findCookieValue(request, name);
        clear(request, response, code);
        if (value == null) return null;
        try {
            String[] parts = value.split("\\.", -1);
            if (parts.length != 2 || !MessageDigest.isEqual(sign(parts[0]).getBytes(StandardCharsets.US_ASCII),
                    parts[1].getBytes(StandardCharsets.US_ASCII))) return null;
            String[] payload = new String(Base64.getUrlDecoder().decode(parts[0]), StandardCharsets.UTF_8).split("\n", 3);
            if (!validPayload(payload, code)) return null;
            return payload[2];
        } catch (IllegalArgumentException invalid) {
            return null;
        }
    }

    private boolean validPayload(String[] payload, String code) {
        return !(payload.length != 3 || !code.equals(payload[0])
                    || clock.instant().getEpochSecond() >= Long.parseLong(payload[1])
                    || !payload[2].startsWith(PATH) || payload[2].contains("\r") || payload[2].contains("\n"));
    }

    public void clear(HttpServletRequest request,HttpServletResponse response, String code) {
        cookie(request, response, code, "", Duration.ZERO);
    }

    private String name(String code) { return IdentityConstants.COOKIE_APP_CONTINUATION_PREFIX + code.toUpperCase(Locale.ROOT); }

    private void cookie(HttpServletRequest request, HttpServletResponse response, String code, String value, Duration age) {
        CookieUtils.addHttpOnlyLaxCookie(request, response, name(code), value, secure, age);
    }

    private String sign(String value) {
        return CryptoUtils.hmacSha256Base64Url(key, value);
    }
}
