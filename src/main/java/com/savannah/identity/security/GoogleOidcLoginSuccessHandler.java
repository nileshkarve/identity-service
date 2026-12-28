package com.savannah.identity.security;

import com.savannah.identity.service.GoogleOidcRegistrationService;
import com.savannah.identity.service.AuthSessionService;
import com.savannah.identity.repository.ApplicationRepository;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.time.Clock;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.stereotype.Component;

@Component
public class GoogleOidcLoginSuccessHandler implements AuthenticationSuccessHandler {
    private final ObjectProvider<ClientRegistrationRepository> registrations;
    private final GoogleOidcRegistrationService google;
    private final Clock clock;
    private final AuthSessionService sessions;
    private final ApplicationRepository applications;

    public GoogleOidcLoginSuccessHandler(ObjectProvider<ClientRegistrationRepository> registrations,
            GoogleOidcRegistrationService google,
            AuthSessionService sessions, ApplicationRepository applications, Clock clock) {
        this.registrations = registrations;
        this.google = google;
        this.clock = clock;
        this.sessions = sessions;
        this.applications = applications;
    }

    @Override
    public void onAuthenticationSuccess(HttpServletRequest request, HttpServletResponse response,
            Authentication authentication) throws IOException, ServletException {
        try {
            OAuth2AuthenticationToken oauth = (OAuth2AuthenticationToken) authentication;
            OidcUser user = (OidcUser) oauth.getPrincipal();
            var repository = registrations.getIfAvailable();
            var registration = repository == null ? null
                    : repository.findByRegistrationId(oauth.getAuthorizedClientRegistrationId());
            if (registration == null) throw new IllegalStateException("OIDC client registration is missing");
            Object emailVerified = user.getClaims().get("email_verified");
            google.validateClaims(user.getIssuer() == null ? null : user.getIssuer().toString(), user.getSubject(),
                    user.getAudience(), emailVerified, user.getExpiresAt(), registration.getClientId(), clock.instant());
            Object requestedApplication = request.getAttribute(GoogleApplicationAuthorizationRequestRepository.APPLICATION_CODE_ATTRIBUTE);
            String applicationCode = requestedApplication instanceof String value ? value : null;
            var account = google.register(applicationCode, registration.getClientId(), user.getIssuer().toString(),
                    user.getSubject(), user.getEmail(), user.getFullName(), Boolean.TRUE.equals(emailVerified));
            var issued=sessions.federated(account.getId(), account.getApplicationId());
            var application=applications.findById(account.getApplicationId()).orElseThrow();
            ApplicationContextCookie.set(request,response,application.getCode(),issued.reference(),issued.expiresAt());
            response.setHeader("Cache-Control", "no-store");
            response.setStatus(HttpServletResponse.SC_NO_CONTENT);
        } catch (RuntimeException failure) {
            org.slf4j.LoggerFactory.getLogger(getClass()).warn("Google OIDC login failed (correlationId={})",
                    org.slf4j.MDC.get("correlationId"), failure);
            response.sendError(HttpServletResponse.SC_UNAUTHORIZED, "External authentication was rejected");
        }
    }
}
