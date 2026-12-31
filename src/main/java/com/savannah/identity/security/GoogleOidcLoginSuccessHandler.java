package com.savannah.identity.security;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import com.savannah.identity.constant.IdentityConstants;
import com.savannah.identity.service.GoogleProvisioningException;
import org.slf4j.MDC;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;


import com.savannah.identity.entity.AuditEventType;
import com.savannah.identity.entity.AuditOutcome;
import com.savannah.identity.entity.ApplicationAccount;
import com.savannah.identity.service.GoogleOidcRegistrationService;
import com.savannah.identity.service.AuthSessionService;
import com.savannah.identity.repository.ApplicationRepository;
import com.savannah.identity.service.SecurityAuditService;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.time.Clock;

import lombok.extern.slf4j.Slf4j;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.stereotype.Component;

@Slf4j
@Component
@RequiredArgsConstructor
public class GoogleOidcLoginSuccessHandler implements AuthenticationSuccessHandler {
    private final GoogleOidcFailureResponder failureResponder;
    private final ObjectProvider<ClientRegistrationRepository> registrations;
    private final GoogleOidcRegistrationService google;
    private final Clock clock;
    private final AuthSessionService sessions;

    

    @Override
    public void onAuthenticationSuccess(HttpServletRequest request, HttpServletResponse response,
            Authentication authentication) throws IOException, ServletException {
        Object requestedApplication = request.getAttribute(GoogleApplicationAuthorizationRequestRepository.APPLICATION_CODE_ATTRIBUTE);
        String applicationCode = requestedApplication instanceof String value ? value : null;
        try {
            ApplicationAccount account = register(applicationCode, (OAuth2AuthenticationToken) authentication);
            redirect(request, response, account);
        } catch (RuntimeException failure) {
            handleFailure(request, response, applicationCode, failure);
        }
    }

    private ApplicationAccount register(String applicationCode, OAuth2AuthenticationToken oauth) {
        OidcUser user = (OidcUser) oauth.getPrincipal();
        var repository = registrations.getIfAvailable();
        var registration = repository == null ? null : repository.findByRegistrationId(oauth.getAuthorizedClientRegistrationId());
        if (registration == null) throw new IllegalStateException("OIDC client registration is missing");
        Object emailVerified = user.getClaims().get(IdentityConstants.CLAIM_EMAIL_VERIFIED);
        google.validateClaims(user.getIssuer() == null ? null : user.getIssuer().toString(), user.getSubject(),
                user.getAudience(), emailVerified, user.getExpiresAt(), registration.getClientId(), clock.instant());
        return google.register(applicationCode, registration.getClientId(), user.getIssuer().toString(),
                user.getSubject(), user.getEmail(), user.getFullName(), Boolean.TRUE.equals(emailVerified));
    }

    private void redirect(HttpServletRequest request, HttpServletResponse response, ApplicationAccount account) throws IOException {
        var issued = sessions.federated(account.getId(), account.getApplicationId());
        var application = failureResponder.applications().findById(account.getApplicationId()).orElseThrow();
        ApplicationContextCookie.set(request, response, application.getCode(), issued.reference(), issued.expiresAt(), clock.instant());
        response.setHeader("Cache-Control", "no-store");
        String target = failureResponder.continuation().consume(request, response, application.getCode());
        response.sendRedirect(target == null ? application.getLoginUrl() : request.getContextPath() + target);
    }

    private void handleFailure(HttpServletRequest request, HttpServletResponse response, String applicationCode,
            RuntimeException failure) throws IOException {
        log.warn("Google login rejected correlationId={}", MDC.get("correlationId"));
        var app = applicationCode == null ? null : failureResponder.applications().findByCode(applicationCode).orElse(null);
        if (app == null) {
            failureResponder.problems().write(request, response, HttpStatus.BAD_REQUEST,
                    "Application context unavailable", "invalid_application");
            return;
        }
        failureResponder.continuation().clear(request, response, app.getCode());
        GoogleRedirectError error = redirectError(failure);
        if (!(failure instanceof GoogleProvisioningException))
            failureResponder.audit().recordSystem(AuditEventType.GOOGLE_OIDC_FAILURE, AuditOutcome.DENIED,
                    null, null, app.getId(), error.code());
        GoogleRedirects.failure(response, app.getLoginUrl(), error);
    }

    private GoogleRedirectError redirectError(RuntimeException failure) {
        if (failure instanceof GoogleProvisioningException rejected) return rejected.error();
        if (failure instanceof OAuth2AuthenticationException oauthFailure
                && GoogleRedirectError.EMAIL_NOT_VERIFIED.code().equals(oauthFailure.getError().getErrorCode()))
            return GoogleRedirectError.EMAIL_NOT_VERIFIED;
        return GoogleRedirectError.GOOGLE_AUTH_FAILED;
    }
}
