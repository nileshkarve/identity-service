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

public interface SecurityAuditService {
    public void recordSystem(AuditEventType type,AuditOutcome outcome,UUID userId,UUID accountId,UUID appId,String metadata);
    public void recordCurrent(AuditEventType type,AuditOutcome outcome,UUID accountId,UUID appId,String metadata);

}
