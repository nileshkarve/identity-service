package com.savannah.identity.security;

import com.google.auth.oauth2.GoogleCredentials;
import java.security.KeyFactory;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.Map;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Profile;
import org.springframework.http.MediaType;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientResponseException;

@Component
@Profile({"uat", "prod"})
public class GoogleCloudKmsJwtSigningProvider implements JwtSigningProvider {
    private final String baseUrl;
    private final String keyVersion;
    private final GoogleCredentials credentials;
    private final RestClient client;
    private volatile RSAPublicKey publicKey;

    public GoogleCloudKmsJwtSigningProvider(
            @Value("${identity.jwt.kms.base-url:https://cloudkms.googleapis.com}") String baseUrl,
            @Value("${identity.jwt.kms.key-version}") String keyVersion) {
        try {
            this.credentials = GoogleCredentials.getApplicationDefault()
                    .createScoped("https://www.googleapis.com/auth/cloud-platform");
        } catch (Exception ex) {
            throw new IllegalStateException("Google Cloud ADC is unavailable", ex);
        }
        this.baseUrl = baseUrl.replaceAll("/$", "");
        this.keyVersion = keyVersion;
        SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
        factory.setConnectTimeout(2000);
        factory.setReadTimeout(3000);
        this.client = RestClient.builder().baseUrl(this.baseUrl).requestFactory(factory).build();
    }

    @Override
    public String keyId() {
        return keyVersion.substring(keyVersion.lastIndexOf('/') + 1);
    }

    @Override
    public RSAPublicKey publicKey() {
        RSAPublicKey current = publicKey;
        if (current != null) return current;
        synchronized (this) {
            if (publicKey == null) {
                Map<?, ?> body = client.get().uri("/v1/{key}:publicKey", keyVersion)
                        .headers(headers -> headers.setBearerAuth(accessToken()))
                        .retrieve().body(Map.class);
                try {
                    String pem = String.valueOf(body.get("pem"));
                    byte[] der = Base64.getMimeDecoder().decode(pem
                            .replace("-----BEGIN PUBLIC KEY-----", "")
                            .replace("-----END PUBLIC KEY-----", ""));
                    publicKey = (RSAPublicKey) KeyFactory.getInstance("RSA")
                            .generatePublic(new X509EncodedKeySpec(der));
                    if (publicKey.getModulus().bitLength() < 3072) {
                        throw new IllegalStateException("KMS key must be RSA-3072 or stronger");
                    }
                } catch (Exception ex) {
                    throw new IllegalStateException("KMS public key response is invalid", ex);
                }
            }
            return publicKey;
        }
    }

    @Override
    public byte[] sign(byte[] signingInput) {
        try {
            byte[] digest = java.security.MessageDigest.getInstance("SHA-256").digest(signingInput);
            for (int attempt = 0; attempt < 2; attempt++) {
                try {
                    Map<?, ?> response = client.post().uri("/v1/{key}:asymmetricSign", keyVersion)
                            .headers(headers -> headers.setBearerAuth(accessToken()))
                            .contentType(MediaType.APPLICATION_JSON)
                            .body(Map.of("digest", Map.of("sha256", Base64.getEncoder().encodeToString(digest))))
                            .retrieve().body(Map.class);
                    return Base64.getDecoder().decode(String.valueOf(response.get("signature")));
                } catch (RuntimeException ex) {
                    if (attempt == 1 || (ex instanceof RestClientResponseException response
                            && response.getStatusCode().is4xxClientError())) throw ex;
                }
            }
            throw new IllegalStateException("KMS signing failed");
        } catch (Exception ex) {
            throw new IllegalStateException("KMS signing failed", ex);
        }
    }

    private String accessToken() {
        try {
            credentials.refreshIfExpired();
            return credentials.getAccessToken().getTokenValue();
        } catch (Exception ex) {
            throw new IllegalStateException("Could not get Google access token", ex);
        }
    }
}
