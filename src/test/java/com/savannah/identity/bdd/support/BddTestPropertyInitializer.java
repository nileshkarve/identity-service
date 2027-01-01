package com.savannah.identity.bdd.support;

import java.security.SecureRandom;
import java.util.Base64;
import org.springframework.context.ApplicationContextInitializer;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.core.env.MapPropertySource;
import java.util.Map;

public final class BddTestPropertyInitializer implements ApplicationContextInitializer<ConfigurableApplicationContext> {
    @Override
    public void initialize(ConfigurableApplicationContext context) {
        SecureRandom random = new SecureRandom();
        byte[] hmac = new byte[32];
        byte[] idempotency = new byte[32];
        random.nextBytes(hmac);
        random.nextBytes(idempotency);
        String password = Base64.getUrlEncoder().withoutPadding().encodeToString(random.generateSeed(24));
        String store = generateStore(password);
        context.getEnvironment().getPropertySources().addFirst(new MapPropertySource("bddEphemeralSecrets", Map.of(
                "spring.security.oauth2.client.registration.google.client-secret", Base64.getUrlEncoder().withoutPadding().encodeToString(idempotency),
                "identity.app-session.hmac-key", Base64.getEncoder().encodeToString(hmac),
                "identity.idempotency.hmac-key", Base64.getUrlEncoder().withoutPadding().encodeToString(idempotency),
                "server.ssl.enabled", true,
                "server.ssl.key-store", store,
                "server.ssl.key-store-type", "PKCS12",
                "server.ssl.key-store-password", password,
                "identity.outbox.key", Base64.getEncoder().encodeToString(random.generateSeed(32)),
                "spring.datasource.password", "")));
    }

    private String generateStore(String password) {
        try {
            var directory = java.nio.file.Files.createTempDirectory("identity-bdd-");
            var file = directory.resolve("server.p12");
            createCertificate(file, password);
            var trust = directory.resolve("trust.p12");
            createTrustStore(file, trust, password);
            System.setProperty("javax.net.ssl.trustStore", trust.toString());
            System.setProperty("javax.net.ssl.trustStorePassword", password);
            directory.toFile().deleteOnExit();
            file.toFile().deleteOnExit();
            trust.toFile().deleteOnExit();
            return file.toUri().toString();
        } catch (java.io.IOException failure) {
            throw new IllegalStateException("Cannot create BDD TLS store", failure);
        }
    }

    private void createTrustStore(java.nio.file.Path store, java.nio.file.Path trust, String password)
            throws java.io.IOException {
        String tool = java.nio.file.Path.of(System.getProperty("java.home"), "bin",
                System.getProperty("os.name").startsWith("Windows") ? "keytool.exe" : "keytool").toString();
        var cert = store.resolveSibling("server.cer");
        runTool(new ProcessBuilder(tool, "-exportcert", "-alias", "bdd", "-keystore", store.toString(),
                "-storepass:env", "BDD_STORE_PASSWORD", "-file", cert.toString()), password);
        runTool(new ProcessBuilder(tool, "-importcert", "-noprompt", "-alias", "bdd", "-file", cert.toString(),
                "-keystore", trust.toString(), "-storetype", "PKCS12", "-storepass:env",
                "BDD_STORE_PASSWORD"), password);
        cert.toFile().deleteOnExit();
    }

    private void runTool(ProcessBuilder command, String password) throws java.io.IOException {
        command.environment().put("BDD_STORE_PASSWORD", password);
        try {
            if (command.inheritIO().start().waitFor() != 0) throw new java.io.IOException("Keytool failed");
        } catch (InterruptedException failure) {
            Thread.currentThread().interrupt();
            throw new java.io.IOException("Keytool interrupted", failure);
        }
    }

    private void createCertificate(java.nio.file.Path file, String password) throws java.io.IOException {
        String executable = System.getProperty("os.name").startsWith("Windows") ? "keytool.exe" : "keytool";
        var command = new ProcessBuilder(java.nio.file.Path.of(System.getProperty("java.home"), "bin", executable).toString(),
                "-genkeypair", "-alias", "bdd", "-keyalg", "RSA", "-keysize", "3072", "-validity", "2",
                "-dname", "CN=localhost", "-ext", "SAN=dns:localhost", "-storetype", "PKCS12",
                "-keystore", file.toString(), "-storepass:env", "BDD_STORE_PASSWORD");
        command.environment().put("BDD_STORE_PASSWORD", password);
        try {
            if (command.inheritIO().start().waitFor() != 0) throw new java.io.IOException("Certificate generation failed");
        } catch (InterruptedException failure) {
            Thread.currentThread().interrupt();
            throw new java.io.IOException("Certificate generation interrupted", failure);
        }
    }
}