package com.savannah.identity.service;
import com.savannah.identity.domain.*;
import com.savannah.identity.repository.IdentityAuditEventRepository;
import com.savannah.identity.security.IdentityUserDetails;
import java.time.Clock;
import java.time.Instant;
import java.util.UUID;
import org.slf4j.MDC;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
@Service
public class SecurityAuditService {
    private final IdentityAuditEventRepository events;
    private final Clock clock;
    public SecurityAuditService(IdentityAuditEventRepository events,Clock clock) { this.events=events; this.clock=clock; }
    @Transactional public void recordSystem(AuditEventType type,AuditOutcome outcome,UUID userId,UUID accountId,UUID appId,String metadata) {
        events.save(new IdentityAuditEvent(userId==null?ActorType.SYSTEM:ActorType.USER,userId,accountId,appId,MDC.get("clientId"),type,outcome,Instant.now(clock),metadata));
    }
    @Transactional public void recordCurrent(AuditEventType type,AuditOutcome outcome,UUID accountId,UUID appId,String metadata) {
        Authentication auth=SecurityContextHolder.getContext().getAuthentication();
        UUID userId=null; ActorType actorType=ActorType.SYSTEM;
        if(auth!=null && auth.isAuthenticated() && auth.getPrincipal() instanceof IdentityUserDetails details) { userId=details.userId(); actorType=ActorType.USER; }
        events.save(new IdentityAuditEvent(actorType,userId,accountId,appId,MDC.get("clientId"),type,outcome,Instant.now(clock),metadata));
    }
}
