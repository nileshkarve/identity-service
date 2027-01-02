package com.savannah.identity.bdd;
import com.savannah.identity.bdd.support.BddTestConfiguration;
import com.savannah.identity.bdd.support.BddTestPropertyInitializer;
import io.cucumber.spring.CucumberContextConfiguration;
import org.springframework.boot.resttestclient.autoconfigure.AutoConfigureRestTestClient;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.ContextConfiguration;
@CucumberContextConfiguration
@SpringBootTest(webEnvironment=SpringBootTest.WebEnvironment.RANDOM_PORT)
@AutoConfigureRestTestClient
@ActiveProfiles("bdd")
@Import(BddTestConfiguration.class)
@ContextConfiguration(initializers = BddTestPropertyInitializer.class)
public class CucumberSpringConfiguration {}
