package com.savannah.identity.service;
import com.savannah.identity.entity.*;
import com.savannah.identity.repository.IdentityAuditEventRepository;
import com.savannah.identity.security.AuthenticatedIdentityResolver;
import java.time.Clock;
import java.time.Instant;
import java.util.UUID;
import org.slf4j.MDC;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.annotation.Propagation;
@Service
public class SecurityAuditService {
    private final IdentityAuditEventRepository events;
    private final Clock clock;
    public SecurityAuditService(IdentityAuditEventRepository events,Clock clock) { this.events=events;
     this.clock=clock;
    }
    @Transactional(propagation = Propagation.REQUIRES_NEW) public void recordSystem(AuditEventType type,AuditOutcome outcome,UUID userId,UUID accountId,UUID appId,String metadata) {
        events.save(new IdentityAuditEvent(userId==null?ActorType.SYSTEM:ActorType.USER,userId,accountId,appId,MDC.get("clientId"),type,outcome,Instant.now(clock),metadata));
    }
    @Transactional(propagation = Propagation.REQUIRES_NEW) public void recordCurrent(AuditEventType type,AuditOutcome outcome,UUID accountId,UUID appId,String metadata) {
        Authentication auth=SecurityContextHolder.getContext().getAuthentication();
        UUID userId=null;
        ActorType actorType=ActorType.SYSTEM;
        userId = AuthenticatedIdentityResolver.userId(auth);
        if(userId != null) {
         actorType=ActorType.USER;
        }
        events.save(new IdentityAuditEvent(actorType,userId,accountId,appId,MDC.get("clientId"),type,outcome,Instant.now(clock),metadata));
    }
}
