package com.savannah.identity.util;
import java.security.GeneralSecurityException;


import com.savannah.identity.constant.IdentityConstants;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

public final class CryptoUtils {
    private CryptoUtils() { }

    public static byte[] sha256(byte[] input) {
        try { return MessageDigest.getInstance(IdentityConstants.SHA_256).digest(input); }
        catch (NoSuchAlgorithmException ex) { throw new IllegalStateException("SHA-256 is unavailable", ex); }
    }

    public static byte[] sha256(String utf8Input) { return sha256(utf8Input.getBytes(StandardCharsets.UTF_8)); }

    public static byte[] hmacSha256(byte[] key, byte[] input) {
        try {
            Mac mac = Mac.getInstance(IdentityConstants.HMAC_SHA_256);
            mac.init(new SecretKeySpec(key, IdentityConstants.HMAC_SHA_256));
            return mac.doFinal(input);
        } catch (GeneralSecurityException ex) { throw new IllegalStateException("HMAC unavailable", ex); }
    }

    public static String hmacSha256Base64Url(byte[] key, String asciiInput) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(hmacSha256(key, asciiInput.getBytes(StandardCharsets.US_ASCII)));
    }

    public static byte[] decodeBase64Key(String base64Key, int minBytes, String propertyName) {
        byte[] key;
        try { key = Base64.getDecoder().decode(base64Key); }
        catch (RuntimeException ex) { throw new IllegalStateException(propertyName + " must be base64 encoded", ex); }
        if (key.length < minBytes) throw new IllegalStateException(propertyName + " must contain at least " + minBytes + " bytes");
        return key;
    }

    public static String randomBase64UrlToken(SecureRandom random, int byteLength) {
        byte[] bytes = new byte[byteLength];
        random.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
}
