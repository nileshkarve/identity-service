package com.savannah.identity.service.impl;

import com.savannah.identity.util.CryptoUtils;
import java.time.Clock;
import java.time.Instant;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.stereotype.Component;

@Component
@RequiredArgsConstructor
public class LoginSourceBudget {
    private static final int MAX_SOURCES = 8192;
    private static final int MAX_ATTEMPTS = 120;
    private final Clock clock;
    private final Map<String, Window> windows = new LinkedHashMap<>(128, 0.75f, true);

    public synchronized void check(String source) {
        String key = HexFormat.of().formatHex(CryptoUtils.sha256(source == null ? "unknown" : source));
        Instant now = clock.instant();
        Window previous = windows.get(key);
        if (previous == null || !now.isBefore(previous.until())) {
            if (windows.size() >= MAX_SOURCES) windows.remove(windows.keySet().iterator().next());
            windows.put(key, new Window(now.plusSeconds(60), 1));
            return;
        }
        if (previous.count() >= MAX_ATTEMPTS) throw new BadCredentialsException("Invalid credentials");
        windows.put(key, new Window(previous.until(), previous.count() + 1));
    }

    private record Window(Instant until, int count) { }
}
