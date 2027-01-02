package com.savannah.identity.security;

import com.savannah.identity.config.IdentityProperties;
import com.savannah.identity.constant.IdentityConstants;
import com.savannah.identity.util.CryptoUtils;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.http.ResponseCookie;
import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.security.oauth2.client.web.AuthorizationRequestRepository;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;

import static java.nio.charset.StandardCharsets.UTF_8;

public final class GoogleApplicationAuthorizationRequestRepository
        implements AuthorizationRequestRepository<OAuth2AuthorizationRequest> {
    public static final String APPLICATION_CODE_ATTRIBUTE =
            GoogleApplicationAuthorizationRequestRepository.class.getName() + ".applicationCode";
    private static final Duration TTL = Duration.ofMinutes(5);
    private static final String SELECT = "SELECT REQUEST_DATA FROM GOOGLE_AUTH_REQ "
            + "WHERE STATE_ID = ? AND BROWSER_ID = ? AND EXPIRES_AT > ?";
    private static final String DELETE = "DELETE FROM GOOGLE_AUTH_REQ WHERE STATE_ID = ? AND BROWSER_ID = ?";
    private static final Set<String> FIELDS = Set.of("registration_id", "nonce", "code_verifier",
            "code_challenge", "code_challenge_method", IdentityConstants.CLAIM_APP, "prompt", "access_type");
    private final JdbcOperations jdbc;
    private final Clock clock;
    private final SecureRandom random = new SecureRandom();
    private final SecretKeySpec key;

    public GoogleApplicationAuthorizationRequestRepository(JdbcOperations jdbc, Clock clock, IdentityProperties properties) {
        this.jdbc = jdbc;
        this.clock = clock;
        this.key = deriveKey(properties);
    }

    private SecretKeySpec deriveKey(IdentityProperties properties) {
        byte[] master = CryptoUtils.decodeBase64Key(properties.appSession().hmacKey(), 32, "IDENTITY_APP_SESSION_HMAC_KEY");
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(master, "HmacSHA256"));
            return new SecretKeySpec(mac.doFinal("google-request-v1".getBytes(UTF_8)), "AES");
        } catch (GeneralSecurityException failure) {
            throw new IllegalStateException("Google state protection unavailable", failure);
        }
    }

    @Override
    public OAuth2AuthorizationRequest loadAuthorizationRequest(HttpServletRequest request) {
        return lookup(request, false);
    }

    @Override
    public void saveAuthorizationRequest(OAuth2AuthorizationRequest value, HttpServletRequest request,
            HttpServletResponse response) {
        if (value == null) {
            removeAuthorizationRequest(request, response);
            return;
        }
        String id = digest(value.getState());
        String browser = CryptoUtils.randomBase64UrlToken(random, 32);
        jdbc.update("DELETE FROM GOOGLE_AUTH_REQ WHERE EXPIRES_AT <= ?", now());
        jdbc.update("INSERT INTO GOOGLE_AUTH_REQ (STATE_ID, BROWSER_ID, EXPIRES_AT, REQUEST_DATA) VALUES (?, ?, ?, ?)",
                id, digest(browser), Long.toString(clock.instant().plus(TTL).toEpochMilli()), encrypt(value, id));
        cookie(request, response, id, browser, TTL);
    }

    @Override
    public OAuth2AuthorizationRequest removeAuthorizationRequest(HttpServletRequest request, HttpServletResponse response) {
        OAuth2AuthorizationRequest value = lookup(request, true);
        if (value != null) {
            request.setAttribute(APPLICATION_CODE_ATTRIBUTE, value.getAdditionalParameters().get(IdentityConstants.CLAIM_APP));
            cookie(request, response, digest(value.getState()), "", Duration.ZERO);
        }
        return value;
    }

    private OAuth2AuthorizationRequest lookup(HttpServletRequest request, boolean consume) {
        String state = request.getParameter("state");
        if (state == null || state.length() > 512 || request.getCookies() == null) return null;
        String id = digest(state);
        String browser = Arrays.stream(request.getCookies()).filter(item -> name(id).equals(item.getName()))
                .map(item -> digest(item.getValue())).findFirst().orElse(null);
        if (browser == null) return null;
        var rows = jdbc.queryForList(SELECT, String.class, id, browser, now());
        if (rows.isEmpty()) return null;
        if (consume && jdbc.update(DELETE + " AND EXPIRES_AT > ?", id, browser, now()) != 1) return null;
        return decrypt(rows.getFirst(), state, id);
    }

    private String now() {
        return Long.toString(clock.millis());
    }

    private String digest(String value) {
        return HexFormat.of().formatHex(CryptoUtils.sha256(value));
    }

    private String name(String id) {
        return "GOOGLE_" + id.substring(0, 24);
    }

    private void cookie(HttpServletRequest request, HttpServletResponse response, String id, String value, Duration ttl) {
        response.addHeader("Set-Cookie", ResponseCookie.from(name(id), value).secure(true).httpOnly(true)
                .sameSite("Lax").path(request.getContextPath() + "/login/oauth2/code/google").maxAge(ttl).build().toString());
    }

    private String encrypt(OAuth2AuthorizationRequest value, String id) {
        byte[] iv = new byte[12];
        random.nextBytes(iv);
        try {
            byte[] ciphertext = cipher(Cipher.ENCRYPT_MODE, iv, id).doFinal(encode(value));
            return Base64.getEncoder().encodeToString(iv) + "." + Base64.getEncoder().encodeToString(ciphertext);
        } catch (GeneralSecurityException | IOException failure) {
            throw new IllegalStateException("Cannot protect Google request", failure);
        }
    }

    private Cipher cipher(int mode, byte[] iv, String id) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(mode, key, new GCMParameterSpec(128, iv));
        cipher.updateAAD(id.getBytes(UTF_8));
        return cipher;
    }

    private byte[] encode(OAuth2AuthorizationRequest value) throws IOException {
        var bytes = new java.io.ByteArrayOutputStream();
        try (var output = new java.io.DataOutputStream(bytes)) {
            output.writeUTF(value.getAuthorizationUri());
            output.writeUTF(value.getClientId());
            output.writeUTF(value.getRedirectUri());
            output.writeUTF(String.join(" ", value.getScopes()));
            writeFields(output, value.getAttributes());
            writeFields(output, value.getAdditionalParameters());
        }
        return bytes.toByteArray();
    }

    private void writeFields(java.io.DataOutputStream output, Map<String, Object> fields) throws IOException {
        for (String field : FIELDS.stream().sorted().toList()) {
            Object value = fields.get(field);
            output.writeBoolean(value instanceof String);
            if (value instanceof String string) output.writeUTF(string);
        }
    }

    private OAuth2AuthorizationRequest decrypt(String payload, String state, String id) {
        try {
            String[] parts = payload.split("[.]", 2);
            byte[] iv = Base64.getDecoder().decode(parts[0]);
            byte[] data = cipher(Cipher.DECRYPT_MODE, iv, id).doFinal(Base64.getDecoder().decode(parts[1]));
            return decode(data, state);
        } catch (GeneralSecurityException | IOException | IllegalArgumentException failure) {
            return null;
        }
    }

    private OAuth2AuthorizationRequest decode(byte[] data, String state) throws IOException {
        try (var input = new java.io.DataInputStream(new java.io.ByteArrayInputStream(data))) {
            return OAuth2AuthorizationRequest.authorizationCode().state(state)
                    .authorizationUri(input.readUTF()).clientId(input.readUTF()).redirectUri(input.readUTF())
                    .scopes(Set.copyOf(List.of(input.readUTF().split(" "))))
                    .attributes(readFields(input)).additionalParameters(readFields(input)).build();
        }
    }

    private Map<String, Object> readFields(java.io.DataInputStream input) throws IOException {
        Map<String, Object> fields = new LinkedHashMap<>();
        for (String field : FIELDS.stream().sorted().toList()) {
            if (input.readBoolean()) fields.put(field, input.readUTF());
        }
        return fields;
    }
}
