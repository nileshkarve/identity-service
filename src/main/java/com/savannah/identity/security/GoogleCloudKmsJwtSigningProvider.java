package com.savannah.identity.security;

import com.google.auth.oauth2.GoogleCredentials;
import java.net.URI;
import java.net.http.HttpClient;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import tools.jackson.databind.json.JsonMapper;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Profile;
import org.springframework.http.MediaType;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.client.ResourceAccessException;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientResponseException;

@Component
@Profile({"uat", "prod"})
public class GoogleCloudKmsJwtSigningProvider implements JwtSigningProvider {
    private static final Pattern KEY_VERSION_PATTERN = Pattern.compile(
            "^projects/[^/]+/locations/[^/]+/keyRings/[^/]+/cryptoKeys/[^/]+/cryptoKeyVersions/[^/]+$");

    private final String baseUrl;
    private final String keyVersion;
    private final GoogleCredentials credentials;
    private final RestClient client;
    private final JsonMapper jsonMapper = JsonMapper.builder().build();
    private final List<String> previousKeyVersions;
    private volatile List<JwtVerificationKey> verificationKeys;

    @Autowired
    public GoogleCloudKmsJwtSigningProvider(
            @Value("${identity.jwt.kms.base-url:https://cloudkms.googleapis.com}") String baseUrl,
            @Value("${identity.jwt.kms.key-version}") String keyVersion,
            @Value("${identity.jwt.kms.previous-key-versions:}") String previousKeyVersions) {
        this(baseUrl, keyVersion, previousKeyVersions, applicationDefaultCredentials());
    }

    public GoogleCloudKmsJwtSigningProvider(String baseUrl, String keyVersion, String previousKeyVersions,
            GoogleCredentials credentials) {
        this.baseUrl = baseUrl.replaceAll("/$", "");
        this.keyVersion = validateKeyVersion(keyVersion);
        this.previousKeyVersions = parsePreviousKeyVersions(previousKeyVersions, this.keyVersion);
        this.credentials = credentials.createScoped("https://www.googleapis.com/auth/cloud-platform");
        HttpClient httpClient = HttpClient.newBuilder()
                .version(HttpClient.Version.HTTP_1_1)
                .connectTimeout(Duration.ofSeconds(2))
                .build();
        JdkClientHttpRequestFactory factory = new JdkClientHttpRequestFactory(httpClient);
        factory.setReadTimeout(Duration.ofSeconds(3));
        this.client = RestClient.builder().requestFactory(factory).build();
    }

    private static GoogleCredentials applicationDefaultCredentials() {
        try {
            return GoogleCredentials.getApplicationDefault();
        } catch (Exception ex) {
            throw new IllegalStateException("Google Cloud ADC is unavailable", ex);
        }
    }

    private static String validateKeyVersion(String version) {
        if (version == null || !KEY_VERSION_PATTERN.matcher(version).matches()) {
            throw new IllegalArgumentException("KMS key version must be a complete Cloud KMS cryptoKeyVersion resource name");
        }
        return version;
    }

    private static List<String> parsePreviousKeyVersions(String configured, String current) {
        LinkedHashSet<String> versions = new LinkedHashSet<>();
        for (String version : configured.split(",")) {
            String value = version.trim();
            if (value.isEmpty()) {
                continue;
            }
            validateKeyVersion(value);
            if (!value.equals(current)) {
                versions.add(value);
            }
        }
        return List.copyOf(versions);
    }

    @Override
    public String keyId() {
        return keyId(keyVersion);
    }

    private static String keyId(String version) {
        return version.substring(version.lastIndexOf('/') + 1);
    }

    @Override
    public RSAPublicKey publicKey() {
        return verificationKeys().getFirst().publicKey();
    }

    @Override
    public List<JwtVerificationKey> verificationKeys() {
        List<JwtVerificationKey> current = verificationKeys;
        if (current != null) {
            return current;
        }
        synchronized (this) {
            if (verificationKeys == null) {
                List<JwtVerificationKey> keys = new ArrayList<>();
                keys.add(loadVerificationKey(keyVersion));
                for (String previousVersion : previousKeyVersions) {
                    keys.add(loadVerificationKey(previousVersion));
                }
                long distinct = keys.stream().map(JwtVerificationKey::keyId).distinct().count();
                if (distinct != keys.size()) {
                    throw new IllegalStateException("KMS verification key IDs must be unique");
                }
                verificationKeys = List.copyOf(keys);
            }
            return verificationKeys;
        }
    }

    private JwtVerificationKey loadVerificationKey(String version) {
        PublicKeyResponse response = client.get()
                .uri(URI.create(baseUrl + "/v1/" + version + ":publicKey"))
                .headers(headers -> headers.setBearerAuth(accessToken()))
                .retrieve()
                .body(PublicKeyResponse.class);
        if (response == null || response.pem() == null || response.pem().isBlank()
                || response.algorithm() == null || response.algorithm().isBlank()) {
            throw new IllegalStateException("KMS public key response is incomplete");
        }
        try {
            byte[] der = Base64.getMimeDecoder().decode(response.pem()
                    .replace("-----BEGIN PUBLIC KEY-----", "")
                    .replace("-----END PUBLIC KEY-----", ""));
            RSAPublicKey publicKey = (RSAPublicKey) KeyFactory.getInstance("RSA")
                    .generatePublic(new X509EncodedKeySpec(der));
            if (publicKey.getModulus().bitLength() < 3072) {
                throw new IllegalStateException("KMS key must be RSA-3072 or stronger");
            }
            return new JwtVerificationKey(keyId(version), publicKey);
        } catch (Exception ex) {
            throw new IllegalStateException("KMS public key response is invalid", ex);
        }
    }

    /**
     * Signs a JWT signing input with the configured Cloud KMS key version.
     * Network and retryable service failures are retried; successful but malformed
     * response bodies fail closed without repeating the signing operation.
     *
     * @param signingInput compact-JWS header and payload bytes
     * @return raw RSA-PSS signature bytes returned by Cloud KMS
     * @throws IllegalStateException when KMS is unavailable or returns an invalid signature
     */
    @Override
    public byte[] sign(byte[] signingInput) {
        final byte[] digest;
        try {
            digest = MessageDigest.getInstance(com.savannah.identity.IdentityConstants.SHA_256).digest(signingInput);
        } catch (java.security.NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 is unavailable", ex);
        }

        SignResponse response = requestSignature(digest);
        if (response == null || response.signature() == null || response.signature().isBlank()) {
            throw new IllegalStateException("KMS signing response does not contain a signature");
        }
        try {
            return Base64.getDecoder().decode(response.signature());
        } catch (IllegalArgumentException ex) {
            throw new IllegalStateException("KMS signing response contains an invalid signature", ex);
        }
    }

    private SignResponse requestSignature(byte[] digest) {
        String responseBody = null;
        for (int attempt = 0; attempt < 2; attempt++) {
            try {
                responseBody = client.post()
                        .uri(URI.create(baseUrl + "/v1/" + keyVersion + ":asymmetricSign"))
                        .headers(headers -> headers.setBearerAuth(accessToken()))
                        .contentType(MediaType.APPLICATION_JSON)
                        .body(Map.of("digest", Map.of("sha256", Base64.getEncoder().encodeToString(digest))))
                        .retrieve()
                        .body(String.class);
                break;
            } catch (ResourceAccessException ex) {
                if (attempt == 1) {
                    throw new IllegalStateException("KMS signing request failed", ex);
                }
            } catch (RestClientResponseException ex) {
                int status = ex.getStatusCode().value();
                boolean retryable = ex.getStatusCode().is5xxServerError() || status == 429;
                if (!retryable || attempt == 1) {
                    throw new IllegalStateException("KMS signing request failed with HTTP " + status, ex);
                }
            }
        }
        if (responseBody == null) {
            throw new IllegalStateException("KMS signing failed");
        }
        try {
            return jsonMapper.readValue(responseBody, SignResponse.class);
        } catch (tools.jackson.core.JacksonException ex) {
            throw new IllegalStateException("KMS signing response is invalid", ex);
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

    private record PublicKeyResponse(String pem, String algorithm) {}

    private record SignResponse(String signature) {}
}
