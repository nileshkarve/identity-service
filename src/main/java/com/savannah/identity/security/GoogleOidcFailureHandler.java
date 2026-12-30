package com.savannah.identity.security;

import com.savannah.identity.repository.ApplicationRepository;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.authentication.AuthenticationFailureHandler;
import org.springframework.stereotype.Component;

@Component
public class GoogleOidcFailureHandler implements AuthenticationFailureHandler {
    private final ApplicationRepository applications;
    private final ApplicationContinuation continuation;

    public GoogleOidcFailureHandler(ApplicationRepository applications, ApplicationContinuation continuation) {
        this.applications = applications;
        this.continuation = continuation;
    }

    @Override
    public void onAuthenticationFailure(HttpServletRequest request, HttpServletResponse response,
            AuthenticationException failure) throws IOException {
        Object code = request.getAttribute(GoogleApplicationAuthorizationRequestRepository.APPLICATION_CODE_ATTRIBUTE);
        var app = code instanceof String value ? applications.findByCode(value).orElse(null) : null;
        if (app == null) {
            response.setStatus(400);
            response.setContentType("application/problem+json");
            response.getWriter().write("{\"title\":\"Application context unavailable\",\"errorCode\":\"invalid_application\"}");
            return;
        }
        continuation.clear(request, response, app.getCode());
        GoogleRedirects.failure(response, app.getLoginUrl(), GoogleRedirectError.GOOGLE_AUTH_FAILED);
    }
}
