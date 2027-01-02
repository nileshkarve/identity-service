package com.savannah.identity.bdd.support;

import org.springframework.core.env.Environment;
import org.springframework.stereotype.Component;

@Component
public record PlatformSettings(Environment environment, ScenarioContext context) {}
