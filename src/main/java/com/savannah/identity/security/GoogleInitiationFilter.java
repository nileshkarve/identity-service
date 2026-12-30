package com.savannah.identity.security;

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

public class GoogleInitiationFilter extends OncePerRequestFilter {
    private final ApplicationRepository applications;
    private final SecurityAuditService audit;

    public GoogleInitiationFilter(ApplicationRepository applications, SecurityAuditService audit) {
        this.applications = applications;
        this.audit = audit;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return !request.getRequestURI().equals(request.getContextPath() + "/oauth2/authorization/google");
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String code = request.getParameter("app");
        var app = code == null || code.isBlank() ? null : applications.findByCode(code).orElse(null);
        if (app == null || app.getStatus() != EntityStatus.ACTIVE) {
            response.setStatus(code == null || code.isBlank() ? 400 : 404);
            response.setContentType("application/problem+json");
            response.getWriter().write("{\"title\":\"Application unavailable\",\"errorCode\":\"invalid_application\"}");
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
