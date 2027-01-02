package com.savannah.identity.bdd.support;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import com.github.tomakehurst.wiremock.WireMockServer;
import com.github.tomakehurst.wiremock.common.ConsoleNotifier;
import com.github.tomakehurst.wiremock.core.WireMockConfiguration;
import static com.github.tomakehurst.wiremock.client.WireMock.*;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.core.env.Environment;
import lombok.extern.slf4j.Slf4j;
@Slf4j
@TestConfiguration
public class BddTestConfiguration {
    @Bean @Primary RecordingJavaMailSender recordingJavaMailSender(
            org.springframework.beans.factory.ObjectProvider<com.savannah.identity.service.impl.MailDeliveryWorker> worker) {
        return new RecordingJavaMailSender(() -> worker.getObject().dispatch());
    }

    @Bean(destroyMethod = "stop")
    WireMockServer googleOidcWireMock(WireMockStubSupport stubs) {
        WireMockServer server = new WireMockServer(WireMockConfiguration.options()
                .port(9561)
                .notifier(new ConsoleNotifier(false)));
        server.start();
        log.info("Google OIDC WireMock started on port 9561");
        stubs.registerGoogle(server);
        return server;
    }

    @Bean(destroyMethod = "stop")
    WireMockServer kmsWireMock(WireMockStubSupport stubs) {
        WireMockServer server = new WireMockServer(WireMockConfiguration.options()
                .port(9562)
                .notifier(new ConsoleNotifier(false)));
        server.start();
        log.info("GCP KMS WireMock started on port 9562");
        stubs.registerKms(server);
        return server;
    }
    @Bean
    ClientRegistrationRepository clientRegistrationRepository(Environment environment) {
        ClientRegistration google = ClientRegistration.withRegistrationId("google")
                .clientId("identity-google-local")
                .clientSecret(environment.getRequiredProperty("spring.security.oauth2.client.registration.google.client-secret"))
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri("{baseUrl}/login/oauth2/code/{registrationId}")
                .scope("openid", "profile", "email")
                .authorizationUri("http://localhost:9561/authorize")
                .tokenUri("http://localhost:9561/token")
                .userInfoUri("http://localhost:9561/userinfo")
                .userNameAttributeName("sub")
                .jwkSetUri("http://localhost:9561/jwks")
                .clientName("Google BDD")
                .build();
        return new InMemoryClientRegistrationRepository(google);
    }

}
