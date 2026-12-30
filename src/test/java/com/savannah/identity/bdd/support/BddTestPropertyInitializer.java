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
        context.getEnvironment().getPropertySources().addFirst(new MapPropertySource("bddEphemeralSecrets", Map.of(
                "spring.security.oauth2.client.registration.google.client-secret", Base64.getUrlEncoder().withoutPadding().encodeToString(idempotency),
                "identity.app-session.hmac-key", Base64.getEncoder().encodeToString(hmac),
                "identity.idempotency.hmac-key", Base64.getUrlEncoder().withoutPadding().encodeToString(idempotency),
                "spring.datasource.password", "")));
    }
}
