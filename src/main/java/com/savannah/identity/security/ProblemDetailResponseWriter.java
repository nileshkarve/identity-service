package com.savannah.identity.security;

import com.savannah.identity.constant.IdentityConstants;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.slf4j.MDC;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ProblemDetail;
import org.springframework.stereotype.Component;
import tools.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.util.Map;

@Slf4j
@Component
@RequiredArgsConstructor
public class ProblemDetailResponseWriter {
    private final ObjectMapper objectMapper;
    private final Clock clock;

    public void write(HttpServletRequest request, HttpServletResponse response, HttpStatus status,
            String title, String code) throws IOException {
        write(request, response, status, title, code, Map.of());
    }

    public void write(HttpServletRequest request, HttpServletResponse response, HttpStatus status,
            String title, String code, Map<String, Object> extraProperties) throws IOException {
        ProblemDetail body = ProblemDetail.forStatus(status);
        body.setTitle(title);
        body.setInstance(URI.create(request.getRequestURI()));
        body.setProperty("errorCode", code);
        body.setProperty("timestamp", Instant.now(clock));
        body.setProperty("correlationId", MDC.get(IdentityConstants.MDC_CORRELATION_ID));
        if (extraProperties != null) extraProperties.forEach(body::setProperty);
        log.warn("{} {} {}", status.value(), request.getRequestURI(), code);
        response.setStatus(status.value());
        response.setContentType(MediaType.APPLICATION_PROBLEM_JSON_VALUE);
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        objectMapper.writeValue(response.getWriter(), body);
    }
}
