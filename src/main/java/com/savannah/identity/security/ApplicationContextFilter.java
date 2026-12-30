package com.savannah.identity.security;

import com.savannah.identity.entity.ApplicationAuthenticationSession;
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
public class ApplicationContextFilter extends OncePerRequestFilter {
    private final ApplicationContinuation continuation;
    private final AuthSessionService sessions;
    private final ApplicationOauthClientRepository clients;
    private final ApplicationAccountRepository accounts;
    private final ApplicationRepository applications;
    private final SecurityAuditService audit;
    public ApplicationContextFilter(AuthSessionService sessions, ApplicationOauthClientRepository clients,
            ApplicationAccountRepository accounts, ApplicationRepository applications, SecurityAuditService audit, ApplicationContinuation continuation) {
        this.continuation = continuation;
        this.sessions=sessions;
         this.clients=clients;
         this.accounts=accounts;
         this.applications=applications;
        this.audit=audit;
    }
    @Override protected boolean shouldNotFilter(HttpServletRequest request) { return !request.getRequestURI().endsWith("/oauth2/authorize");
    }
    @Override protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String clientId=request.getParameter("client_id");
        String reference=request.getHeader("X-Application-Context");
        var client=clients.findByClientId(clientId==null?"":clientId).filter(c->c.getStatus().name().equals("ACTIVE")).orElse(null);
        var app=client==null?null:applications.findById(client.getApplicationId()).orElse(null);
        if (app == null || app.getStatus() != com.savannah.identity.entity.EntityStatus.ACTIVE) {
            response.setStatus(400);
            response.setContentType("application/problem+json");
            response.getWriter().write("{\"title\":\"Unknown or inactive OAuth client\",\"status\":400,\"errorCode\":\"invalid_client\"}");
            return;
        }
        String clientType=client==null?"":client.getClientType().toUpperCase(java.util.Locale.ROOT);
        if (client!=null && (clientType.contains("BFF") || clientType.contains("PUBLIC_SPA"))
                && (request.getParameter("code_challenge")==null || !"S256".equals(request.getParameter("code_challenge_method")))) {
            audit.recordSystem(AuditEventType.AUTHENTICATION_FAILURE,AuditOutcome.DENIED,null,null,app==null?null:app.getId(),"oauth-pkce-s256-required");
            response.setStatus(HttpServletResponse.SC_BAD_REQUEST);
            response.setContentType("application/problem+json");
            response.getWriter().write("{\"title\":\"PKCE S256 is required\",\"status\":400}");
            return;
        }
        if(reference==null && app!=null && request.getCookies()!=null) {
            String cookieName=ApplicationContextCookie.name(app.getCode());
            reference=java.util.Arrays.stream(request.getCookies()).filter(cookie->cookie.getName().equals(cookieName))
                    .map(jakarta.servlet.http.Cookie::getValue).findFirst().orElse(null);
        }
        ApplicationAuthenticationSession session=app==null?null:sessions.resolve(reference,app.getId());
        if (session == null) {
            audit.recordSystem(AuditEventType.AUTHENTICATION_FAILURE, AuditOutcome.DENIED, null, null, app.getId(), "application-session-required");
            String accept = request.getHeader("Accept");
            boolean jsonOnly = accept != null && accept.contains("application/json") && !accept.contains("text/html");
            if ("GET".equals(request.getMethod()) && !jsonOnly) {
                continuation.save(request, response, app.getCode(), request.getQueryString());
                response.sendRedirect(app.getLoginUrl());
            } else {
                response.setStatus(401);
                response.setContentType("application/problem+json");
                String code = app.getCode().replaceAll("[^A-Za-z0-9_-]", "");
                response.getWriter().write("{\"title\":\"Application authentication required\",\"status\":401,\"applicationCode\":\"" + code + "\"}");
            }
            return;
        }
        var account=accounts.findById(session.getApplicationAccountId()).orElseThrow();
        UserDetails principal = User.withUsername(account.getIdentityUserId().toString())
                .password("")
                .authorities("ROLE_APP_AUTHENTICATED")
                .build();
        var authorities = new java.util.ArrayList<org.springframework.security.core.GrantedAuthority>();
        authorities.add(new SimpleGrantedAuthority("ROLE_APP_AUTHENTICATED"));
        FactorGrantedAuthority factor = com.savannah.identity.IdentityConstants.GOOGLE_OIDC.equalsIgnoreCase(session.getAuthMethod())
                ? FactorGrantedAuthority.withFactor(com.savannah.identity.IdentityConstants.GOOGLE_OIDC).issuedAt(session.getCreatedAt()).build()
                : FactorGrantedAuthority.withAuthority(FactorGrantedAuthority.PASSWORD_AUTHORITY)
                        .issuedAt(session.getCreatedAt()).build();
        authorities.add(factor);
        var authentication = new UsernamePasswordAuthenticationToken(principal, "", authorities);
        authentication.setDetails(String.join(":", account.getId().toString(), app.getId().toString(),
                session.getAuthMethod(), session.getId().toString()));
        var context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(authentication);
        SecurityContextHolder.setContext(context);
        chain.doFilter(request,response);
    }
}
