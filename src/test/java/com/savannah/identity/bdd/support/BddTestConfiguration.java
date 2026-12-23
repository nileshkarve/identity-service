package com.savannah.identity.bdd.support;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.mail.javamail.JavaMailSender;
import com.github.tomakehurst.wiremock.WireMockServer;
import com.github.tomakehurst.wiremock.common.ConsoleNotifier;
import com.github.tomakehurst.wiremock.core.WireMockConfiguration;
import static com.github.tomakehurst.wiremock.client.WireMock.*;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
@TestConfiguration
public class BddTestConfiguration {
    @Bean @Primary RecordingJavaMailSender recordingJavaMailSender() { return new RecordingJavaMailSender(); }

    @Bean(destroyMethod = "stop")
    WireMockServer googleOidcWireMock() {
        WireMockServer server = new WireMockServer(WireMockConfiguration.options()
                .port(9561)
                .notifier(new ConsoleNotifier(true)));
        server.start();
        System.out.println("[WireMock Google OIDC] Started at http://localhost:9561");
        System.out.println("[WireMock Google OIDC] Stubs: GET /.well-known/openid-configuration, GET /jwks, GET /userinfo, POST /token");
        server.stubFor(get(urlEqualTo("/.well-known/openid-configuration"))
                .willReturn(okJson(resource("wiremock/google/openid-configuration.json"))));
        server.stubFor(get(urlEqualTo("/jwks"))
                .willReturn(okJson(resource("wiremock/google/jwks.json"))));
        server.stubFor(get(urlEqualTo("/userinfo"))
                .willReturn(okJson(resource("wiremock/google/userinfo.json"))));
        server.stubFor(post(urlEqualTo("/token"))
                .willReturn(aResponse().withStatus(400).withHeader("Content-Type", "application/json")
                        .withBody(resource("wiremock/google/error.json"))));
        return server;
    }

    @Bean
    ClientRegistrationRepository clientRegistrationRepository() {
        ClientRegistration google = ClientRegistration.withRegistrationId("google")
                .clientId("identity-google-local")
                .clientSecret("bdd-google-secret")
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

    private static String resource(String path) {
        try (var input = BddTestConfiguration.class.getClassLoader().getResourceAsStream(path)) {
            if (input == null) throw new IllegalStateException("Missing WireMock fixture: " + path);
            return new String(input.readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
        } catch (java.io.IOException ex) {
            throw new IllegalStateException("Could not read WireMock fixture: " + path, ex);
        }
    }

}
