package com.savannah.identity.bdd;

import com.savannah.identity.bdd.support.BddFixtures;
import com.savannah.identity.bdd.support.BddScenarioState;
import io.cucumber.java.en.Given;
import org.springframework.beans.factory.annotation.Autowired;

public class CommonSteps {
    @Autowired private BddFixtures fixtures;
    @Autowired private BddScenarioState state;

    @Given("an active password account is ready for application {string}")
    public void activePasswordAccountReady(String prefix) {
        state.setPasswordAccount(fixtures.createActivePasswordAccount(fixtures.uniqueCode(prefix),
                fixtures.uniqueEmail(prefix), "Fixture-Password-2026!"));
    }

    @Given("an active console password account is ready")
    public void activeConsolePasswordAccountReady() {
        state.setPasswordAccount(fixtures.createActiveConsolePasswordAccount("console-http"));
    }
}
