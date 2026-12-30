package com.savannah.identity.security;
import lombok.RequiredArgsConstructor;
import com.savannah.identity.entity.EntityStatus;
import java.util.ArrayList;
import java.util.Locale;
import org.springframework.security.core.GrantedAuthority;

import com.savannah.identity.util.CookieUtils;
import com.savannah.identity.constant.IdentityConstants;

import com.savannah.identity.entity.ApplicationAuthenticationSession;
import com.savannah.identity.entity.Application;
import com.savannah.identity.repository.ApplicationAccountRepository;
import com.savannah.identity.repository.ApplicationOauthClientRepository;
import com.savannah.identity.repository.ApplicationRepository;
import com.savannah.identity.service.AuthSessionService;
import com.savannah.identity.service.SecurityAuditService;
import com.savannah.identity.entity.AuditEventType;
import com.savannah.identity.entity.AuditOutcome;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

@Component
@RequiredArgsConstructor
public class ApplicationContextFilter extends OncePerRequestFilter {
    private final ApplicationContinuation continuation;
    private final AuthSessionService sessions;
    private final ApplicationOauthClientRepository clients;
    private final ApplicationAccountRepository accounts;
    private final ApplicationRepository applications;
    private final SecurityAuditService audit;
    
    @Override protected boolean shouldNotFilter(HttpServletRequest request) { return !request.getRequestURI().endsWith("/oauth2/authorize");
    }
    @Override protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        Application app = applicationFor(request.getParameter(IdentityConstants.CLAIM_CLIENT_ID));
        if (app == null) { rejectClient(response); return; }
        if (requiresPkce(request)) { rejectPkce(response, app); return; }
        ApplicationAuthenticationSession session = sessions.resolve(sessionReference(request, app), app.getId());
        if (session == null) { missingSession(request, response, app); return; }
        establishContext(session, app);
        chain.doFilter(request, response);
    }

    private Application applicationFor(String clientId) {
        var client = clients.findByClientId(clientId == null ? "" : clientId)
                .filter(value -> value.getStatus() == EntityStatus.ACTIVE).orElse(null);
        Application app = client == null ? null : applications.findById(client.getApplicationId()).orElse(null);
        return app != null && app.getStatus() == EntityStatus.ACTIVE ? app : null;
    }

    private void rejectClient(HttpServletResponse response) throws IOException {
        response.setStatus(400);
        response.setContentType("application/problem+json");
        response.getWriter().write("{\"title\":\"Unknown or inactive OAuth client\",\"status\":400,\"errorCode\":\"invalid_client\"}");
    }

    private boolean requiresPkce(HttpServletRequest request) {
        String clientId = request.getParameter(IdentityConstants.CLAIM_CLIENT_ID);
        var client = clients.findByClientId(clientId == null ? "" : clientId).orElseThrow();
        String type = client.getClientType().toUpperCase(Locale.ROOT);
        return (type.contains(IdentityConstants.CLIENT_TYPE_BFF_MARKER)
                || type.contains(IdentityConstants.CLIENT_TYPE_PUBLIC_SPA))
                && (request.getParameter("code_challenge") == null
                || !"S256".equals(request.getParameter("code_challenge_method")));
    }

    private void rejectPkce(HttpServletResponse response, Application app) throws IOException {
        audit.recordSystem(AuditEventType.AUTHENTICATION_FAILURE, AuditOutcome.DENIED, null, null,
                app.getId(), "oauth-pkce-s256-required");
        response.setStatus(HttpServletResponse.SC_BAD_REQUEST);
        response.setContentType("application/problem+json");
        response.getWriter().write("{\"title\":\"PKCE S256 is required\",\"status\":400}");
    }

    private String sessionReference(HttpServletRequest request, Application app) {
        String reference = request.getHeader(IdentityConstants.HEADER_APPLICATION_CONTEXT);
        return reference == null ? CookieUtils.findCookieValue(request, ApplicationContextCookie.name(app.getCode())) : reference;
    }

    private void missingSession(HttpServletRequest request, HttpServletResponse response, Application app) throws IOException {
        audit.recordSystem(AuditEventType.AUTHENTICATION_FAILURE, AuditOutcome.DENIED, null, null,
                app.getId(), "application-session-required");
        String accept = request.getHeader("Accept");
        boolean jsonOnly = accept != null && accept.contains("application/json") && !accept.contains("text/html");
        if ("GET".equals(request.getMethod()) && !jsonOnly) {
            continuation.save(request, response, app.getCode(), request.getQueryString());
            response.sendRedirect(app.getLoginUrl());
        } else {
            rejectSession(response, app);
        }
    }

    private void rejectSession(HttpServletResponse response, Application app) throws IOException {
        response.setStatus(401);
        response.setContentType("application/problem+json");
        String code = app.getCode().replaceAll("[^A-Za-z0-9_-]", "");
        response.getWriter().write("{\"title\":\"Application authentication required\",\"status\":401,\"applicationCode\":\"" + code + "\"}");
    }

    private void establishContext(ApplicationAuthenticationSession session, Application app) {
        var account = accounts.findById(session.getApplicationAccountId()).orElseThrow();
        UserDetails principal = User.withUsername(account.getIdentityUserId().toString())
                .password("").authorities("ROLE_APP_AUTHENTICATED").build();
        var authentication = new UsernamePasswordAuthenticationToken(principal, "", authorities(session));
        authentication.setDetails(String.join(":", account.getId().toString(), app.getId().toString(),
                session.getAuthMethod(), session.getId().toString()));
        var context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(authentication);
        SecurityContextHolder.setContext(context);
    }

    private ArrayList<GrantedAuthority> authorities(ApplicationAuthenticationSession session) {
        var result = new ArrayList<GrantedAuthority>();
        result.add(new SimpleGrantedAuthority("ROLE_APP_AUTHENTICATED"));
        FactorGrantedAuthority factor = IdentityConstants.GOOGLE_OIDC.equalsIgnoreCase(session.getAuthMethod())
                ? FactorGrantedAuthority.withFactor(IdentityConstants.GOOGLE_OIDC).issuedAt(session.getCreatedAt()).build()
                : FactorGrantedAuthority.withAuthority(FactorGrantedAuthority.PASSWORD_AUTHORITY)
                        .issuedAt(session.getCreatedAt()).build();
        result.add(factor);
        return result;
    }
}
