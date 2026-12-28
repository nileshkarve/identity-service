package com.savannah.identity.config;
import java.time.Clock;
import java.time.Instant;
import java.util.Optional;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.auditing.DateTimeProvider;
import org.springframework.data.jpa.repository.config.EnableJpaAuditing;
@Configuration
@EnableJpaAuditing(dateTimeProviderRef="utcDateTimeProvider")
public class JpaAuditingConfig {
    @Bean Clock utcClock() { return Clock.systemUTC();
    }
    @Bean DateTimeProvider utcDateTimeProvider(Clock clock) { return () -> Optional.of(Instant.now(clock));
    }
}
