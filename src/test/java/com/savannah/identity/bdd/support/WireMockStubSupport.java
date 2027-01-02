package com.savannah.identity.bdd.support;

import com.github.tomakehurst.wiremock.WireMockServer;
import org.springframework.stereotype.Component;
import static com.github.tomakehurst.wiremock.client.WireMock.*;

@Component
public class WireMockStubSupport {
    public void registerDefaults(WireMockServer google, WireMockServer kms) {
        registerGoogle(google);
        registerKms(kms);
    }

    public void registerGoogle(WireMockServer google) {
        google.stubFor(get(urlEqualTo("/.well-known/openid-configuration"))
                .willReturn(okJson(BddTestUtils.readClasspathResource("wiremock/google/openid-configuration.json"))));
        google.stubFor(get(urlEqualTo("/jwks"))
                .willReturn(okJson(BddTestUtils.readClasspathResource("wiremock/google/jwks.json"))));
        google.stubFor(get(urlEqualTo("/userinfo"))
                .willReturn(okJson(BddTestUtils.readClasspathResource("wiremock/google/userinfo.json"))));
        google.stubFor(post(urlEqualTo("/token")).willReturn(aResponse().withStatus(400)
                .withHeader("Content-Type", "application/json")
                .withBody(BddTestUtils.readClasspathResource("wiremock/google/error.json"))));
    }

    public void registerKms(WireMockServer kms) {
        kms.stubFor(get(urlPathMatching("/v1/.+:publicKey"))
                .willReturn(okJson(BddTestUtils.readClasspathResource("wiremock/kms/publicKey.json"))));
        kms.stubFor(post(urlPathMatching("/v1/.+:asymmetricSign"))
                .willReturn(okJson(BddTestUtils.readClasspathResource("wiremock/kms/asymmetricSign.json"))));
    }
}
