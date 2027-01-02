package com.savannah.identity.security;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import com.savannah.identity.constant.IdentityConstants;

import com.savannah.identity.entity.EntityStatus;
import com.savannah.identity.repository.ApplicationRepository;
import com.savannah.identity.service.SecurityAuditService;
import com.savannah.identity.entity.AuditEventType;
import com.savannah.identity.entity.AuditOutcome;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.web.filter.OncePerRequestFilter;

@RequiredArgsConstructor
public class GoogleInitiationFilter extends OncePerRequestFilter {
    private final ApplicationRepository applications;
    private final SecurityAuditService audit;
    private final ProblemDetailResponseWriter problems;

    

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return !request.getRequestURI().equals(request.getContextPath() + "/oauth2/authorization/google");
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String code = request.getParameter(IdentityConstants.CLAIM_APP);
        var app = code == null || code.isBlank() ? null : applications.findByCode(code).orElse(null);
        if (app == null || app.getStatus() != EntityStatus.ACTIVE) {
            HttpStatus status = code == null || code.isBlank() ? HttpStatus.BAD_REQUEST : HttpStatus.NOT_FOUND;
            problems.write(request, response, status, "Application unavailable", "invalid_application");
            return;
        }
        if (!app.isGoogleOidcEnabled()) {
            audit.recordSystem(AuditEventType.GOOGLE_OIDC_FAILURE, AuditOutcome.DENIED, null, null, app.getId(),
                    GoogleRedirectError.GOOGLE_OIDC_DISABLED.code());
            GoogleRedirects.failure(response, app.getLoginUrl(), GoogleRedirectError.GOOGLE_OIDC_DISABLED);
            return;
        }
        chain.doFilter(request, response);
    }
}
