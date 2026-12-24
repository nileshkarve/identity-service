package com.savannah.identity.security;

import com.savannah.identity.service.GoogleOidcRegistrationService;
import com.savannah.identity.service.GoogleOidcClaimsValidator;
import com.savannah.identity.service.ApplicationAuthenticationSessionService;
import com.savannah.identity.repository.ApplicationRepository;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.stereotype.Component;
import org.springframework.beans.factory.annotation.Value;

@Component
public class GoogleOidcLoginSuccessHandler implements AuthenticationSuccessHandler {
    private final ObjectProvider<ClientRegistrationRepository> registrations;
    private final GoogleOidcRegistrationService google;
    private final GoogleOidcClaimsValidator claims;
    private final String expectedIssuer;
    private final ApplicationAuthenticationSessionService sessions;
    private final ApplicationRepository applications;

    public GoogleOidcLoginSuccessHandler(ObjectProvider<ClientRegistrationRepository> registrations,
            GoogleOidcRegistrationService google, GoogleOidcClaimsValidator claims,
            ApplicationAuthenticationSessionService sessions, ApplicationRepository applications,
            @Value("${identity.oidc.google.expected-issuer:https://accounts.google.com}") String expectedIssuer) {
        this.registrations = registrations;
        this.google = google;
        this.claims = claims;
        this.sessions = sessions;
        this.applications = applications;
        this.expectedIssuer = expectedIssuer;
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
            claims.validate(user.getIssuer().toString(), user.getSubject(), user.getAudience(), emailVerified,
                    user.getExpiresAt(), expectedIssuer, registration.getClientId(), java.time.Instant.now());
            var account = google.register(registration.getClientId(), user.getIssuer().toString(), user.getSubject(),
                    user.getEmail(), user.getFullName(), Boolean.TRUE.equals(emailVerified));
            var issued=sessions.federated(account.getId(), account.getApplicationId());
            var application=applications.findById(account.getApplicationId()).orElseThrow();
            ApplicationContextCookie.set(request,response,application.getCode(),issued.reference(),issued.expiresAt());
            response.setHeader("X-Application-Context", issued.reference());
            response.setHeader("Cache-Control", "no-store");
            response.setStatus(HttpServletResponse.SC_NO_CONTENT);
        } catch (RuntimeException failure) {
            response.sendError(HttpServletResponse.SC_UNAUTHORIZED, "External authentication was rejected");
        }
    }
}
