package com.savannah.identity.bdd.support;

import com.savannah.identity.config.BootstrapRunner;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;
import java.util.List;

@Slf4j
@Component
@RequiredArgsConstructor
public class DatabaseCleanupHelper {
    private final JdbcTemplate jdbc;
    private final BootstrapRunner bootstrap;
    private final RecordingJavaMailSender mail;

    public void truncateAllTables() {
        List<String> tables = jdbc.queryForList("""
                SELECT TABLE_NAME FROM INFORMATION_SCHEMA.TABLES
                WHERE TABLE_SCHEMA = 'PUBLIC' AND TABLE_TYPE = 'BASE TABLE'
                AND TABLE_NAME NOT IN ('DATABASECHANGELOG', 'DATABASECHANGELOGLOCK')
                """, String.class);
        jdbc.execute("SET REFERENTIAL_INTEGRITY FALSE");
        try {
            for (String table : tables) jdbc.execute("TRUNCATE TABLE " + table);
            if (tables.contains("REVINFO")) jdbc.execute("ALTER TABLE REVINFO ALTER COLUMN REV RESTART WITH 1");
        } finally {
            jdbc.execute("SET REFERENTIAL_INTEGRITY TRUE");
        }
        log.debug("Cleared {} BDD tables", tables.size());
    }

    public void resetToBootstrappedState() {
        truncateAllTables();
        mail.resetAll();
        bootstrap.run(null);
        mail.messageCount();
    }
}
