package com.savannah.identity.security;

import com.savannah.identity.domain.ApplicationAuthenticationSession;
import com.savannah.identity.repository.ApplicationAccountRepository;
import com.savannah.identity.repository.ApplicationOauthClientRepository;
import com.savannah.identity.repository.ApplicationRepository;
import com.savannah.identity.service.ApplicationAuthenticationSessionService;
import com.savannah.identity.service.SecurityAuditService;
import com.savannah.identity.domain.AuditEventType;
import com.savannah.identity.domain.AuditOutcome;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.List;
import java.util.UUID;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

@Component
public class ApplicationContextFilter extends OncePerRequestFilter {
    private final ApplicationAuthenticationSessionService sessions;
    private final ApplicationOauthClientRepository clients;
    private final ApplicationAccountRepository accounts;
    private final ApplicationRepository applications;
    private final SecurityAuditService audit;
    public ApplicationContextFilter(ApplicationAuthenticationSessionService sessions, ApplicationOauthClientRepository clients,
            ApplicationAccountRepository accounts, ApplicationRepository applications, SecurityAuditService audit) {
        this.sessions=sessions; this.clients=clients; this.accounts=accounts; this.applications=applications; this.audit=audit;
    }
    @Override protected boolean shouldNotFilter(HttpServletRequest request) { return !request.getRequestURI().endsWith("/oauth2/authorize"); }
    @Override protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String clientId=request.getParameter("client_id");
        String reference=request.getHeader("X-Application-Context");
        var client=clients.findByClientId(clientId==null?"":clientId).filter(c->c.getStatus().name().equals("ACTIVE")).orElse(null);
        var app=client==null?null:applications.findById(client.getApplicationId()).orElse(null);
        String clientType=client==null?"":client.getClientType().toUpperCase(java.util.Locale.ROOT);
        if (client!=null && (clientType.contains("BFF") || clientType.contains("PUBLIC_SPA"))
                && (request.getParameter("code_challenge")==null || !"S256".equals(request.getParameter("code_challenge_method")))) {
            audit.recordSystem(AuditEventType.AUTHENTICATION_FAILURE,AuditOutcome.DENIED,null,null,app==null?null:app.getId(),"oauth-pkce-s256-required");
            response.setStatus(HttpServletResponse.SC_BAD_REQUEST); response.setContentType("application/problem+json");
            response.getWriter().write("{\"title\":\"PKCE S256 is required\",\"status\":400}"); return;
        }
        if(reference==null && app!=null && request.getCookies()!=null) {
            String cookieName=ApplicationContextCookie.name(app.getCode());
            reference=java.util.Arrays.stream(request.getCookies()).filter(cookie->cookie.getName().equals(cookieName))
                    .map(jakarta.servlet.http.Cookie::getValue).findFirst().orElse(null);
        }
        ApplicationAuthenticationSession session=app==null?null:sessions.resolve(reference,app.getId());
        if (session==null) { audit.recordSystem(AuditEventType.AUTHENTICATION_FAILURE,AuditOutcome.DENIED,null,null,app==null?null:app.getId(),"application-session-required");
            response.setStatus(HttpServletResponse.SC_UNAUTHORIZED); response.setContentType("application/problem+json");
            response.getWriter().write("{\"title\":\"Application authentication required\",\"status\":401}"); return; }
        var account=accounts.findById(session.getApplicationAccountId()).orElseThrow();
        AppAuthenticationPrincipal principal=new AppAuthenticationPrincipal(account.getIdentityUserId(), account.getId(), app.getId(), app.getCode(), session.getAuthMethod(), session.getId());
        var authentication=new UsernamePasswordAuthenticationToken(principal, "", List.of(new SimpleGrantedAuthority("ROLE_APP_AUTHENTICATED")));
        SecurityContextHolder.getContext().setAuthentication(authentication);
        chain.doFilter(request,response);
    }
    public record AppAuthenticationPrincipal(UUID identityUserId, UUID applicationAccountId, UUID applicationId, String applicationCode, String authenticationMethod, UUID sessionId) { }
}
