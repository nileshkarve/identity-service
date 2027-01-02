package com.savannah.identity.bdd;

import com.github.tomakehurst.wiremock.WireMockServer;
import com.savannah.identity.bdd.support.DatabaseCleanupHelper;
import com.savannah.identity.bdd.support.RecordingJavaMailSender;
import com.savannah.identity.bdd.support.ScenarioContext;
import com.savannah.identity.bdd.support.WireMockStubSupport;
import io.cucumber.java.After;
import io.cucumber.java.Before;
import org.springframework.beans.factory.annotation.Qualifier;

public class BddHooks {
    private final DatabaseCleanupHelper cleanup;
    private final WireMockServer google;
    private final WireMockServer kms;
    private final RecordingJavaMailSender mail;
    private final WireMockStubSupport stubs;
    private final ScenarioContext context;

    public BddHooks(DatabaseCleanupHelper cleanup,
            @Qualifier("googleOidcWireMock") WireMockServer google,
            @Qualifier("kmsWireMock") WireMockServer kms,
            RecordingJavaMailSender mail, WireMockStubSupport stubs, ScenarioContext context) {
        this.cleanup = cleanup;
        this.google = google;
        this.kms = kms;
        this.mail = mail;
        this.stubs = stubs;
        this.context = context;
    }

    @Before(value = "@bootstrap", order = 10)
    public void bootstrapScenario() {
        cleanup.resetToBootstrappedState();
    }

    @Before(value = "not @bootstrap", order = 10)
    public void clearCapturedMail() { mail.clear(); }

    @After(order = 10)
    public void resetScenario() {
        context.clear();
        google.resetAll();
        kms.resetAll();
        stubs.registerDefaults(google, kms);
        cleanup.resetToBootstrappedState();
    }
}
