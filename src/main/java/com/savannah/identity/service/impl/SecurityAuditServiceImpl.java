package com.savannah.identity.service.impl;
import lombok.RequiredArgsConstructor;
import com.savannah.identity.service.SecurityAuditService;
import com.savannah.identity.entity.ActorType;
import com.savannah.identity.entity.AuditEventType;
import com.savannah.identity.entity.AuditOutcome;
import com.savannah.identity.entity.IdentityAuditEvent;
import com.savannah.identity.repository.IdentityAuditEventRepository;
import com.savannah.identity.security.AuthenticatedIdentityResolver;
import java.time.Clock;
import java.time.Instant;
import java.util.UUID;
import org.slf4j.MDC;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.transaction.annotation.Propagation;
@Service
@RequiredArgsConstructor
public class SecurityAuditServiceImpl implements SecurityAuditService {
    private final IdentityAuditEventRepository events;
    private final Clock clock;
    
    public void recordSystem(AuditEventType type,AuditOutcome outcome,UUID userId,UUID accountId,UUID appId,String metadata) {
        persist(event(userId==null?ActorType.SYSTEM:ActorType.USER,userId,accountId,appId,type,outcome,metadata));
    }
    public void recordCurrent(AuditEventType type,AuditOutcome outcome,UUID accountId,UUID appId,String metadata) {
        Authentication auth=SecurityContextHolder.getContext().getAuthentication();
        UUID userId=null;
        ActorType actorType=ActorType.SYSTEM;
        userId = AuthenticatedIdentityResolver.userId(auth);
        if(userId != null) {
         actorType=ActorType.USER;
        }
        persist(event(actorType,userId,accountId,appId,type,outcome,metadata));
    }
    private final PlatformTransactionManager transactions;

    private void persist(IdentityAuditEvent event) {
        if (event.getOutcome() == AuditOutcome.SUCCESS) {
            events.save(event);
            return;
        }
        TransactionTemplate durable = new TransactionTemplate(transactions);
        durable.setPropagationBehavior(Propagation.REQUIRES_NEW.value());
        durable.executeWithoutResult(status -> events.save(event));
    }

    private IdentityAuditEvent event(ActorType actorType, UUID userId, UUID accountId, UUID appId,
            AuditEventType type, AuditOutcome outcome, String metadata) {
        return IdentityAuditEvent.builder().actorType(actorType).actorUserId(userId)
                .applicationAccountId(accountId).applicationId(appId).actorClientId(MDC.get("clientId"))
                .eventType(type).outcome(outcome).occurredAt(Instant.now(clock)).safeMetadata(metadata).build();
    }
}
